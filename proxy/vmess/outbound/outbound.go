package outbound

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"hash/crc64"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Handler is an outbound connection handler for VMess protocol.
type Handler struct {
	parent        *proxyman.Handler
	destination   net.Destination
	authinfo      *vmess.MemoryAccount
	user          *protocol.MemoryUser
	policyManager *policy.Instance
	multiplex     *multiplex.Client
	stopMultiplex context.CancelFunc
}

// New creates a new VMess outbound handler.
func New(ctx context.Context, config *Config) (*Handler, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	dest, err := protocol.NewServerDestination(config.Address, config.Port)
	if err != nil {
		return nil, errors.New("failed to get server destination").Base(err)
	}
	authinfo, err := config.Authinfo.AsAccount()
	if err != nil {
		return nil, errors.New("user account for authentication is not valid").Base(err)
	}

	handler := &Handler{
		parent:        parent,
		destination:   dest,
		authinfo:      authinfo.(*vmess.MemoryAccount),
		user:          config.User.ToOutboundMemoryUser(),
		policyManager: instance.Policy,
	}
	if config.Multiplex != nil {
		poolCtx, stop := context.WithCancel(ctx)
		handler.stopMultiplex = stop
		handler.multiplex = multiplex.NewClient(poolCtx, config.Multiplex, "", func(ctx context.Context) (context.Context, *buf.Link, error) {
			return handler.process(ctx, nil, protocol.RequestCommandMux)
		})
	}

	return handler, nil
}

func (h *Handler) Close() error {
	if h.stopMultiplex != nil {
		h.stopMultiplex()
	}
	return nil
}

func (h *Handler) Name() string {
	return "vmess"
}

// Process implements proxy.Outbound.Process().
func (h *Handler) Process(ctx context.Context, link *buf.Link) error {
	if handled, err := h.multiplex.Dispatch(ctx, link); handled {
		return err
	}
	_, _, err := h.process(ctx, link, 0)
	return err
}

func (h *Handler) process(ctx context.Context, link *buf.Link, command protocol.RequestCommand) (_ context.Context, _ *buf.Link, err error) {
	native := command == protocol.RequestCommandMux
	if native {
		ctx = h.parent.NewDialContext(ctx, h, h.destination)
	}
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return nil, nil, errors.New("target not specified")
	}

	dest := h.destination
	var conn stat.Connection

	err = retry.ExponentialBackoff(5, 200).On(func() error {
		rawConn, err := h.parent.Transport.Dial(ctx, dest)
		if err != nil {
			return err
		}
		conn = h.parent.WrapStatConn(rawConn)

		return nil
	})
	if err != nil {
		return nil, nil, errors.New("failed to find an available destination").Base(err)
	}
	if !native {
		defer conn.Close()
		defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	}

	target := ob.Target
	errors.LogInfo(ctx, "tunneling request to ", target, " via ", dest.NetAddr())

	singleXUDP := target.Network == net.Network_UDP && target.Port != 53 && target.Port != 443
	request := &protocol.RequestHeader{
		Version:  encoding.Version,
		User:     h.user,
		Authinfo: h.authinfo,
		Command:  protocol.RequestCommandTCP,
		Address:  target.Address,
		Port:     target.Port,
		Option:   protocol.RequestOptionChunkStream,
	}
	switch {
	case native || singleXUDP:
		request.Command = protocol.RequestCommandMux
	case target.Network == net.Network_UDP:
		request.Command = protocol.RequestCommandUDP
	}

	account := request.Authinfo.(*vmess.MemoryAccount)
	request.Security = account.Security

	if request.Security == protocol.SecurityType_AES128_GCM || request.Security == protocol.SecurityType_CHACHA20_POLY1305 {
		request.Option.Set(protocol.RequestOptionChunkMasking)
	}
	if shouldEnablePadding(request.Security) && request.Option.Has(protocol.RequestOptionChunkMasking) {
		request.Option.Set(protocol.RequestOptionGlobalPadding)
	}

	if account.AuthenticatedLengthExperiment {
		request.Option.Set(protocol.RequestOptionAuthenticatedLength)
	}

	hashkdf := hmac.New(sha256.New, []byte("VMessBF"))
	hashkdf.Write(account.ID.Bytes())

	behaviorSeed := crc64.Checksum(hashkdf.Sum(nil), crc64.MakeTable(crc64.ISO))

	sessionPolicy := h.policyManager.ForLevel(0)
	if request.User != nil {
		sessionPolicy = h.policyManager.ForLevel(request.User.Level)
	}

	clientSession := encoding.NewClientSession(ctx, int64(behaviorSeed))
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)
	if native {
		context.AfterFunc(ctx, func() { common.Interrupt(stat.TryUnwrapStatsConn(conn)) })
	}
	defer func() {
		if err != nil {
			timer.SetTimeout(0)
		}
	}()

	writer := buf.NewBufferedWriter(buf.NewWriter(conn))
	if err := clientSession.EncodeRequestHeader(request, writer); err != nil {
		return nil, nil, errors.New("failed to encode request").Base(err)
	}

	bodyWriter, err := clientSession.EncodeRequestBody(request, writer)
	if err != nil {
		return nil, nil, errors.New("failed to start encoding").Base(err)
	}
	openResponse := func() (buf.Reader, error) {
		reader := &buf.BufferedReader{Reader: buf.NewReader(conn)}
		if _, err := clientSession.DecodeResponseHeader(reader); err != nil {
			return nil, errors.New("failed to read header").Base(err)
		}
		return clientSession.DecodeResponseBody(request, reader)
	}

	if native {
		if err := writer.SetBuffered(false); err != nil {
			return nil, nil, err
		}
		physical, err := multiplex.OpenLink(ctx, cancel, bodyWriter, timer, openResponse)
		return ctx, physical, err
	}

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

		stream := bodyWriter
		if singleXUDP {
			stream = xudp.NewPacketWriter(bodyWriter, target, xudp.GetGlobalID(ctx))
		}
		if err := buf.CopyOnceTimeout(link.Reader, stream, time.Millisecond*100); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
			return errors.New("failed to write first payload").Base(err)
		}

		if err := writer.SetBuffered(false); err != nil {
			return err
		}

		err := buf.Copy(link.Reader, stream, buf.UpdateActivity(timer))
		if err != nil || account.NoTerminationSignal {
			return err
		}
		return bodyWriter.WriteMultiBuffer(buf.MultiBuffer{})
	}

	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)

		bodyReader, err := openResponse()
		if err != nil {
			return err
		}
		if singleXUDP {
			bodyReader = xudp.NewPacketReader(&buf.BufferedReader{Reader: bodyReader})
		}

		return buf.Copy(bodyReader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseDone, task.Close(link.Writer))
	if err := task.Run(ctx, requestDone, responseDonePost); err != nil {
		return nil, nil, errors.New("connection ends").Base(err)
	}

	return nil, nil, nil
}

var enablePadding atomic.Bool

func shouldEnablePadding(s protocol.SecurityType) bool {
	return enablePadding.Load() || s == protocol.SecurityType_AES128_GCM || s == protocol.SecurityType_CHACHA20_POLY1305 || s == protocol.SecurityType_AUTO
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	paddingValue := platform.NewEnvFlag(platform.UseVmessPadding).GetValue(func() string { return defaultFlagValue })
	enablePadding.Store(paddingValue != defaultFlagValue)
	return nil
}

func init() {
	platform.RegisterEnvReload(reloadEnvSettings)
}
