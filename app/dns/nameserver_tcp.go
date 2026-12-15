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
	xctx "github.com/xtls/xray-core/common/ctx"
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
	s, err := baseTCPNameServer(url, "TCP", disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, err
	}

	s.dispatcher = dispatcher

	errors.LogInfo(context.Background(), "DNS: created TCP client initialized for ", url.String())
	return s, nil
}

// NewTCPLocalNameServer creates DNS over TCP client object for local resolving
func NewTCPLocalNameServer(url *url.URL, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	s, err := baseTCPNameServer(url, "TCPL", disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, err
	}

	errors.LogInfo(context.Background(), "DNS: created Local TCP client initialized for ", url.String())
	return s, nil
}

func baseTCPNameServer(url *url.URL, prefix string, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	port := net.Port(53)
	if url.Port() != "" {
		var err error
		if port, err = net.PortFromString(url.Port()); err != nil {
			return nil, err
		}
	}
	dest := net.TCPDestination(net.ParseAddress(url.Hostname()), port)

	s := &TCPNameServer{
		cacheController: NewCacheController(prefix+"//"+dest.NetAddr(), disableCache, serveStale, serveExpiredTTL),
		destination:     &dest,
		clientIP:        clientIP,
	}

	return s, nil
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

	var deadline time.Time
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	} else {
		deadline = time.Now().Add(time.Second * 5)
	}

	for _, req := range reqs {
		go func(r *dnsRequest) {
			dnsCtx := session.ContextWithContent(ctx, &session.Content{
				Protocol:       "dns",
				SkipDNSResolve: true,
			})

			dnsCtx, cancel := context.WithDeadline(dnsCtx, deadline)
			defer cancel()

			rec, err := s.exchange(dnsCtx, r)
			if err != nil {
				errors.LogErrorInner(ctx, err, "DNS over TCP exchange failed")
				if noResponseErrCh != nil {
					noResponseErrCh <- err
				}
				return
			}

			s.cacheController.updateRecord(r, rec)
		}(req)
	}
}

func (s *TCPNameServer) exchange(ctx context.Context, req *dnsRequest) (*IPRecord, error) {
	frame := buf.New()
	defer func() {
		if frame != nil {
			frame.Release()
		}
	}()
	wire, err := req.msg.AppendPack(frame.Extend(buf.Size)[:2])
	if err != nil {
		return nil, err
	}
	if len(wire) > buf.Size {
		return nil, errors.New("DNS over TCP query too large")
	}
	binary.BigEndian.PutUint16(wire, uint16(len(wire)-2))
	frame.Resize(0, int32(len(wire)))

	var response io.Reader
	if s.dispatcher != nil {
		routeCtx, cancel := xctx.ContextWithParents(toDnsContext(ctx, s.destination.String()), ctx)
		defer cancel()
		if err := routeCtx.Err(); err != nil {
			return nil, err
		}
		link, route := routing.NewLinkPair(routeCtx, s.dispatcher)
		reader := &buf.BufferedReader{Reader: link.Reader}
		stop := context.AfterFunc(routeCtx, func() {
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
		})
		defer func() {
			stop()
			common.Interrupt(link.Reader)
			buf.ReleaseMulti(reader.Buffer)
			common.Close(link.Writer)
		}()
		// Transfer the request buffer to the upload. Keep the upload open
		// until the reply arrives so the outbound does not start its EOF timer.
		request := frame
		frame = nil
		if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{request}); err != nil {
			return nil, err
		}
		go routing.RunLink(routeCtx, s.dispatcher, *s.destination, route)
		frame = buf.New()
		response = reader
	} else {
		conn, err := internet.DialSystem(ctx, *s.destination, nil)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		n, err := conn.Write(frame.Bytes())
		if err != nil {
			return nil, err
		}
		if n != int(frame.Len()) {
			return nil, io.ErrShortWrite
		}
		frame.Clear()
		response = conn
	}

	length, err := serial.ReadUint16(response)
	if err != nil {
		return nil, err
	}
	if _, err := frame.ReadFullFrom(response, int32(length)); err != nil {
		return nil, err
	}
	return parseResponse(frame.Bytes())
}

// QueryIP implements Server.
func (s *TCPNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
