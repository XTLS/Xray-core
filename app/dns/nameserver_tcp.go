package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net/url"
	"sync/atomic"
	"time"

	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

// TCPNameServer implemented DNS over TCP (RFC7766).
type TCPNameServer struct {
	cacheController *CacheController
	destination     *net.Destination
	reqID           uint32
	dispatcher      routing.Dispatcher
	clientIP        net.IP
}

// Close implements common.Closable.
func (s *TCPNameServer) Close() error {
	return s.cacheController.Close()
}

// NewTCPNameServer creates DNS over TCP server object for remote resolving.
func NewTCPNameServer(
	url *url.URL,
	dispatcher routing.Dispatcher,
	disableCache bool, serveStale bool, serveExpiredTTL uint32,
	clientIP net.IP,
) (*TCPNameServer, error) {
	if dispatcher == nil {
		return nil, errors.New("routed TCP DNS requires a dispatcher")
	}
	return baseTCPNameServer(url, "TCP", dispatcher, disableCache, serveStale, serveExpiredTTL, clientIP)
}

// NewTCPLocalNameServer creates DNS over TCP client object for local resolving
func NewTCPLocalNameServer(url *url.URL, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	return baseTCPNameServer(url, "TCPL", nil, disableCache, serveStale, serveExpiredTTL, clientIP)
}

func baseTCPNameServer(url *url.URL, prefix string, dispatcher routing.Dispatcher, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	port := net.Port(53)
	if url.Port() != "" {
		var err error
		if port, err = net.PortFromString(url.Port()); err != nil {
			return nil, err
		}
	}
	dest := net.TCPDestination(net.ParseAddress(url.Hostname()), port)

	errors.LogInfo(context.Background(), "DNS: created ", prefix, " client initialized for ", url.String())
	return &TCPNameServer{
		cacheController: NewCacheController(prefix+"//"+dest.NetAddr(), disableCache, serveStale, serveExpiredTTL),
		destination:     &dest,
		dispatcher:      dispatcher,
		clientIP:        clientIP,
	}, nil
}

// Name implements Server.
func (s *TCPNameServer) Name() string {
	return s.cacheController.name
}

// IsDisableCache implements Server.
func (s *TCPNameServer) IsDisableCache() bool {
	return s.cacheController.disableCache
}

func (s *TCPNameServer) newReqID() uint16 {
	return uint16(atomic.AddUint32(&s.reqID, 1))
}

// getCacheController implements CachedNameserver.
func (s *TCPNameServer) getCacheController() *CacheController {
	return s.cacheController
}

// sendQuery implements CachedNameserver.
func (s *TCPNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns_feature.IPOption) {
	errors.LogInfo(ctx, s.Name(), " querying DNS for: ", fqdn)

	reqs, err := buildReqMsgs(fqdn, option, s.newReqID, genEDNS0Options(s.clientIP, 0))
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to build dns query for ", fqdn)
		if noResponseErrCh != nil {
			if option.IPv4Enable {
				noResponseErrCh <- err
			}
			if option.IPv6Enable {
				noResponseErrCh <- err
			}
		}
		return
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	for _, req := range reqs {
		go func() {
			queryCtx := session.ContextWithContent(ctx, &session.Content{
				Protocol:       "dns",
				SkipDNSResolve: true,
			})

			rec, err := s.exchange(queryCtx, deadline, req)
			if err == nil {
				s.cacheController.updateRecord(req, rec)
				return
			}
			errors.LogErrorInner(ctx, err, "DNS over TCP exchange failed")
			if noResponseErrCh != nil {
				noResponseErrCh <- err
			}
		}()
	}
}

func (s *TCPNameServer) exchange(parent context.Context, deadline time.Time, req *dnsRequest) (*IPRecord, error) {
	// Keep the length and question in the same write for first-packet policies.
	frame := buf.New()
	wire, err := req.msg.AppendPack(frame.Extend(buf.Size)[:2])
	if err != nil {
		frame.Release()
		return nil, err
	}
	if len(wire) > buf.Size {
		frame.Release()
		return nil, errors.New("DNS over TCP query too large")
	}
	binary.BigEndian.PutUint16(wire, uint16(len(wire)-2))
	frame.Resize(0, int32(len(wire)))

	ctx := parent
	if s.dispatcher != nil {
		ctx = toDnsContext(parent, s.destination.String())
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	var response io.Reader
	if s.dispatcher == nil {
		defer frame.Release()
		conn, err := internet.DialSystem(ctx, *s.destination, nil)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer func() {
			if stop() {
				conn.Close()
			}
		}()
		if _, err := conn.Write(frame.Bytes()); err != nil {
			return nil, err
		}
		frame.Clear()
		response = conn
	} else {
		stop := context.AfterFunc(parent, cancel)
		defer stop()
		link, route := routing.NewLinkPair(ctx, s.dispatcher)
		// Hand off the complete question and keep the upload open until the reply.
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
			return nil, err
		}
		defer common.Close(link.Writer)
		reader := &buf.BufferedReader{Reader: link.Reader}
		interrupt := context.AfterFunc(ctx, reader.Interrupt)
		defer func() {
			if interrupt() {
				reader.Interrupt()
			}
			buf.ReleaseMulti(reader.Buffer)
		}()
		go routing.RunLink(ctx, s.dispatcher, *s.destination, route)
		response = reader
		frame = buf.New()
		defer frame.Release()
	}
	size, err := serial.ReadUint16(response)
	if err != nil {
		return nil, err
	}
	if _, err := frame.ReadFullFrom(response, int32(size)); err != nil {
		return nil, err
	}
	return parseResponse(frame.Bytes())
}

// QueryIP implements Server.
func (s *TCPNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
