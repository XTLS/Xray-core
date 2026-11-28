package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	dns_feature "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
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

	s.cacheController.exchangeStreamRequests(ctx, "dns", reqs, noResponseErrCh, func(queryCtx context.Context, req *dnsRequest) (*IPRecord, error) {
		var rec *IPRecord
		b, err := dns.PackMessage(req.msg)
		if err == nil {
			rec, err = s.exchange(queryCtx, b)
		}
		if err != nil {
			errors.LogErrorInner(ctx, err, "DNS over TCP exchange failed")
		}
		return rec, err
	})
}

func (c *CacheController) exchangeStreamRequests(ctx context.Context, protocol string, reqs []*dnsRequest, responseErrors chan<- error, exchange func(context.Context, *dnsRequest) (*IPRecord, error)) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	for _, req := range reqs {
		go func() {
			queryCtx := session.ContextWithContent(ctx, &session.Content{
				Protocol:       protocol,
				SkipDNSResolve: true,
			})
			queryCtx, cancel := context.WithDeadline(queryCtx, deadline)
			defer cancel()
			rec, err := exchange(queryCtx, req)
			if err == nil {
				c.updateRecord(req, rec)
			} else if responseErrors != nil {
				responseErrors <- err
			}
		}()
	}
}

func (s *TCPNameServer) exchange(parent context.Context, request *buf.Buffer) (*IPRecord, error) {
	ctx := parent
	if s.dispatcher != nil {
		ctx = toDnsContext(parent, s.destination.String())
	}
	deadline, _ := parent.Deadline()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	x := &tcpDNSExchange{ctx: ctx, cancel: cancel}
	if err := (&dns.TCPWriter{Writer: &x.request}).WriteMessage(request); err != nil {
		return nil, err
	}
	var err error
	if s.dispatcher != nil {
		err = s.dispatcher.DispatchLink(ctx, *s.destination, &transport.Link{Reader: x, Writer: x})
	} else {
		err = x.exchangeLocal(*s.destination)
	}
	cancel()
	x.Lock()
	defer x.Unlock()
	x.request.Close()
	if x.record != nil || x.err != nil {
		return x.record, x.err
	}
	if err != nil {
		return nil, err
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	return nil, io.ErrUnexpectedEOF
}

type tcpDNSExchange struct {
	sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	request buf.MultiBufferContainer
	frame   [2 + buf.Size]byte
	read    int
	record  *IPRecord
	err     error
}

func (x *tcpDNSExchange) exchangeLocal(dest net.Destination) error {
	conn, err := internet.DialSystem(x.ctx, dest, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(x.ctx, func() { conn.Close() })
	defer stop()
	data, _ := x.request.ReadMultiBuffer()
	if err := buf.NewWriter(conn).WriteMultiBuffer(data); err != nil {
		return err
	}
	return buf.Copy(buf.NewReader(conn), x)
}

func (x *tcpDNSExchange) ReadMultiBuffer() (buf.MultiBuffer, error) {
	x.Lock()
	if x.ctx.Err() == nil && !x.request.IsEmpty() {
		request, err := x.request.ReadMultiBuffer()
		x.Unlock()
		return request, err
	}
	x.Unlock()
	// Keep the request side open until the answer arrives or the route ends.
	<-x.ctx.Done()
	return nil, io.EOF
}

func (x *tcpDNSExchange) WriteMultiBuffer(data buf.MultiBuffer) error {
	defer buf.ReleaseMulti(data)
	x.Lock()
	defer x.Unlock()
	if x.ctx.Err() != nil {
		return io.ErrClosedPipe
	}
	x.read += data.Copy(x.frame[x.read:])
	if x.read < 2 {
		return nil
	}
	end := 2 + int(binary.BigEndian.Uint16(x.frame[:2]))
	if end > len(x.frame) {
		x.err = errors.New("DNS over TCP frame exceeds ", buf.Size, " bytes")
	} else if x.read < end {
		return nil
	} else {
		x.record, x.err = parseResponse(x.frame[2:end])
	}
	x.cancel()
	return x.err
}

func (x *tcpDNSExchange) Close() error {
	x.cancel()
	return nil
}

// QueryIP implements Server.
func (s *TCPNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
