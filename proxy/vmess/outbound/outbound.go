package outbound

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"hash/crc64"
	"sync/atomic"
	"time"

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
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Handler is an outbound connection handler for VMess protocol.
type Handler struct {
	server        *protocol.ServerSpec
	policyManager policy.Manager
	multiplex     *multiplex.Client
	stopMultiplex context.CancelFunc
}

// New creates a new VMess outbound handler.
func New(ctx context.Context, config *Config) (*Handler, error) {
	if config.Receiver == nil {
		return nil, errors.New(`no vnext found`)
	}
	server, err := protocol.NewServerSpecFromPB(config.Receiver)
	if err != nil {
		return nil, errors.New("failed to get server spec").Base(err)
	}

	muxConfig, err := multiplex.NormalizeConfig(config.Multiplex)
	if err != nil {
		return nil, err
	}
	v := core.MustFromContext(ctx)
	handler := &Handler{
		server:        server,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}
	if muxConfig != nil {
		dialer, ok := session.FullHandlerFromContext(ctx).(internet.Dialer)
		if !ok {
			return nil, errors.New("VMess multiplex requires an outbound dialer")
		}
		poolCtx, stop := context.WithCancel(context.Background())
		handler.stopMultiplex = stop
		handler.multiplex = multiplex.NewClient(poolCtx, muxConfig, "", func(ctx context.Context) (context.Context, *transport.Link, error) {
			return handler.process(ctx, nil, dialer, protocol.RequestCommandMux, nil)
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

// Process implements proxy.Outbound.Process().
func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	if handled, err := h.multiplex.Dispatch(ctx, link); handled {
		return err
	}
	_, _, err := h.process(ctx, link, dialer, 0, nil)
	return err
}

func (h *Handler) DialNative(ctx context.Context, dialer internet.Dialer) (net.Conn, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || session.TimeoutOnlyFromContext(ctx) {
		return nil, routing.ErrNativeDialUnsupported
	}
	if conn, handled, err := h.multiplex.Open(ctx); handled {
		return conn, err
	}
	switch outbounds[len(outbounds)-1].Target.Network {
	case net.Network_TCP, net.Network_UDP:
	default:
		return nil, routing.ErrNativeDialUnsupported
	}
	var connection net.Conn
	_, _, err := h.process(ctx, nil, dialer, 0, &connection)
	return connection, err
}

func (h *Handler) process(ctx context.Context, link *transport.Link, dialer internet.Dialer, command protocol.RequestCommand, application *net.Conn) (_ context.Context, _ *transport.Link, err error) {
	native := command == protocol.RequestCommandMux || application != nil
	if command == protocol.RequestCommandMux {
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: h.server.Destination}})
	}
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return nil, nil, errors.New("target not specified")
	}
	ob.Name = "vmess"
	ob.CanSpliceCopy = 3

	rec := h.server
	var conn stat.Connection

	err = retry.ExponentialBackoffContext(ctx, 5, 200).On(func() error {
		rawConn, err := dialer.Dial(ctx, rec.Destination)
		if err != nil {
			return err
		}
		conn = rawConn

		return nil
	})
	if err != nil {
		return nil, nil, errors.New("failed to find an available destination").Base(err)
	}
	if application != nil && ctx.Err() != nil {
		common.Close(conn)
		return nil, nil, ctx.Err()
	}
	if !native {
		defer conn.Close()
	}

	target := ob.Target
	errors.LogInfo(ctx, "tunneling request to ", target, " via ", rec.Destination.NetAddr())

	singleXUDP := target.Network == net.Network_UDP && target.Port != 53 && target.Port != 443
	request := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    rec.User,
		Command: protocol.RequestCommandTCP,
		Address: target.Address,
		Port:    target.Port,
		Option:  protocol.RequestOptionChunkStream,
	}
	switch {
	case command == protocol.RequestCommandMux || singleXUDP:
		request.Command = protocol.RequestCommandMux
	case target.Network == net.Network_UDP:
		request.Command = protocol.RequestCommandUDP
	}

	account := request.User.Account.(*vmess.MemoryAccount)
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

	clientSession := encoding.NewClientSession(ctx, int64(behaviorSeed))
	sessionPolicy := h.policyManager.ForLevel(request.User.Level)
	if application != nil {
		ctx = context.WithoutCancel(ctx)
	} else if session.TimeoutOnlyFromContext(ctx) {
		ctx = context.Background()
	}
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
		body, err := clientSession.DecodeResponseBody(request, reader)
		if err == nil && singleXUDP {
			body = xudp.NewPacketReader(&buf.BufferedReader{Reader: body})
		}
		return body, err
	}
	streamWriter := bodyWriter
	if singleXUDP {
		streamWriter = xudp.NewPacketWriter(bodyWriter, target, xudp.GetGlobalID(ctx))
	}

	if application != nil {
		link, err := proxy.OpenCodecLink(ctx, cancel, streamWriter, timer, openResponse)
		if err != nil {
			return nil, nil, err
		}
		*application = proxy.NewOutboundStream(conn, link, writer, timer, sessionPolicy.Timeouts, firstPayloadTimeout, target.Network, nil)
		return ctx, nil, nil
	}

	if native {
		if err := writer.SetBuffered(false); err != nil {
			return nil, nil, err
		}
		physical, err := proxy.OpenCodecLink(ctx, cancel, bodyWriter, timer, openResponse)
		return ctx, physical, err
	}

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)

		if err := buf.CopyOnceTimeout(link.Reader, streamWriter, firstPayloadTimeout); err != nil && err != buf.ErrNotTimeoutReader && err != buf.ErrReadTimeout {
			return errors.New("failed to write first payload").Base(err)
		}

		if err := writer.SetBuffered(false); err != nil {
			return err
		}

		err := buf.Copy(link.Reader, streamWriter, buf.UpdateActivity(timer))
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

		return buf.Copy(bodyReader, link.Writer, buf.UpdateActivity(timer))
	}

	responseDonePost := task.OnSuccess(responseDone, task.Close(link.Writer))
	if err := task.Run(ctx, requestDone, responseDonePost); err != nil {
		return nil, nil, errors.New("connection ends").Base(err)
	}

	return nil, nil, nil
}

const firstPayloadTimeout = 100 * time.Millisecond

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
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*Config))
	}))

	platform.RegisterEnvReload(reloadEnvSettings)
}
