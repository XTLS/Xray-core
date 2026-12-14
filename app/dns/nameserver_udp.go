package dns

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/dns"
	udp_proto "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/udp"
	"golang.org/x/net/dns/dnsmessage"
)

// ClassicNameServer implemented traditional UDP DNS.
type ClassicNameServer struct {
	sync.RWMutex
	cacheController *CacheController
	address         *net.Destination
	requests        map[uint16]*udpDnsRequest
	udpServer       *udp.Dispatcher
	localMu         sync.Mutex
	local           *localDNSConn
	closed          bool
	requestsCleanup *task.Periodic
	reqID           uint32
	clientIP        net.IP
}

type udpDnsRequest struct {
	dnsRequest
	ctx context.Context
}

// NewClassicNameServer creates udp server object for remote resolving.
func NewClassicNameServer(address net.Destination, dispatcher routing.Dispatcher, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) *ClassicNameServer {
	return newUDPNameServer(address, dispatcher, false, disableCache, serveStale, serveExpiredTTL, clientIP)
}

func newUDPNameServer(address net.Destination, dispatcher routing.Dispatcher, local, disableCache, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) *ClassicNameServer {
	// default to 53 if unspecific
	if address.Port == 0 {
		address.Port = net.Port(53)
	}

	s := &ClassicNameServer{
		cacheController: NewCacheController(strings.ToUpper(address.String()), disableCache, serveStale, serveExpiredTTL),
		address:         &address,
		requests:        make(map[uint16]*udpDnsRequest),
		clientIP:        clientIP,
	}
	s.requestsCleanup = &task.Periodic{
		Interval: time.Minute,
		Execute:  s.RequestsCleanup,
	}
	if local {
		s.cacheController.name = "UDPL//" + address.NetAddr()
	} else {
		s.udpServer = udp.NewDispatcher(dispatcher, s.HandleResponse)
	}

	errors.LogInfo(context.Background(), "DNS: created UDP client initialized for ", address.NetAddr())
	return s
}

// Close implements common.Closable.
func (s *ClassicNameServer) Close() error {
	s.Lock()
	s.requests = nil
	s.Unlock()
	if s.udpServer != nil {
		s.udpServer.RemoveRay()
	} else {
		s.localMu.Lock()
		s.closed = true
		c := s.local
		s.local = nil
		s.localMu.Unlock()
		if c != nil {
			c.timer.SetTimeout(0)
		}
	}
	return errors.Combine(s.requestsCleanup.Close(), s.cacheController.Close())
}

type localDNSConn struct {
	writer buf.Writer
	ctx    context.Context
	timer  *signal.ActivityTimer
}

func (s *ClassicNameServer) sendRequest(req *udpDnsRequest) error {
	payload, err := dns.PackMessage(req.msg)
	if err != nil {
		return err
	}
	s.Lock()
	// Close detaches the pending requests. A late retry must not restart cleanup.
	if s.requests == nil {
		s.Unlock()
		payload.Release()
		return nil
	}
	req.expire = time.Now().Add(8 * time.Second)
	s.requests[req.msg.ID] = req
	common.Must(s.requestsCleanup.Start())
	s.Unlock()

	if s.udpServer != nil {
		s.udpServer.Dispatch(toDnsContext(req.ctx, s.address.String()), *s.address, payload)
		return nil
	}
	// udp+local reuses the same socket for a resolver, including EDNS retries.
	s.localMu.Lock()
	if s.closed {
		s.localMu.Unlock()
		payload.Release()
		return nil
	}
	c := s.local
	if c == nil || c.ctx.Err() != nil {
		ctx, cancel := context.WithCancel(toDnsContext(req.ctx, s.address.String()))
		if ctx.Err() != nil {
			s.localMu.Unlock()
			cancel()
			payload.Release()
			return nil
		}
		socket, err := internet.DialSystem(ctx, *s.address, nil)
		if err != nil {
			s.localMu.Unlock()
			payload.Release()
			cancel()
			errors.LogInfoInner(ctx, err, "failed to open local DNS socket")
			return nil
		}
		c = &localDNSConn{writer: buf.NewWriter(socket), ctx: ctx}
		c.timer = signal.CancelAfterInactivity(ctx, func() {
			cancel()
			socket.Close()
		}, time.Minute)
		s.local = c
		context.AfterFunc(ctx, func() { c.timer.SetTimeout(0) })
		go s.readLocal(c, buf.NewPacketReader(socket))
	}
	s.localMu.Unlock()
	if c.ctx.Err() != nil {
		payload.Release()
		return nil
	}
	if err := c.writer.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
		c.timer.SetTimeout(0)
	}
	return nil
}

func (s *ClassicNameServer) readLocal(c *localDNSConn, reader buf.Reader) {
	defer c.timer.SetTimeout(0)
	for {
		packets, err := reader.ReadMultiBuffer()
		if c.ctx.Err() != nil {
			buf.ReleaseMulti(packets)
			return
		}
		for _, packet := range packets {
			c.timer.Update()
			s.handleResponse(c.ctx, packet)
		}
		if err != nil {
			return
		}
	}
}

// NewUDPNameServer creates a UDP DNS client from a URL.
func NewUDPNameServer(url *url.URL, dispatcher routing.Dispatcher, local bool, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*ClassicNameServer, error) {
	if url.Hostname() == "" {
		return nil, errors.New("missing UDP nameserver host")
	}
	port := net.Port(53)
	if url.Port() != "" {
		var err error
		if port, err = net.PortFromString(url.Port()); err != nil {
			return nil, err
		}
	}
	address := net.UDPDestination(net.ParseAddress(url.Hostname()), port)
	return newUDPNameServer(address, dispatcher, local, disableCache, serveStale, serveExpiredTTL, clientIP), nil
}

// Name implements Server.
func (s *ClassicNameServer) Name() string {
	return s.cacheController.name
}

// IsDisableCache implements Server.
func (s *ClassicNameServer) IsDisableCache() bool {
	return s.cacheController.disableCache
}

// RequestsCleanup clears expired items from cache
func (s *ClassicNameServer) RequestsCleanup() error {
	now := time.Now()
	s.Lock()
	defer s.Unlock()

	if len(s.requests) == 0 {
		return errors.New(s.Name(), " nothing to do. stopping...")
	}

	for id, req := range s.requests {
		if req.expire.Before(now) {
			delete(s.requests, id)
		}
	}

	if len(s.requests) == 0 {
		s.requests = make(map[uint16]*udpDnsRequest)
	}

	return nil
}

// HandleResponse handles udp response packet from remote DNS server.
func (s *ClassicNameServer) HandleResponse(ctx context.Context, packet *udp_proto.Packet) {
	s.handleResponse(ctx, packet.Payload)
}

func (s *ClassicNameServer) handleResponse(ctx context.Context, payload *buf.Buffer) {
	ipRec, err := parseResponse(payload.Bytes())
	payload.Release()
	if err != nil {
		errors.LogErrorInner(ctx, err, s.Name(), " fail to parse responded DNS udp")
		return
	}

	s.Lock()
	req, ok := s.requests[ipRec.ReqID]
	delete(s.requests, ipRec.ReqID)
	s.Unlock()
	if !ok {
		errors.LogErrorInner(ctx, err, s.Name(), " cannot find the pending request")
		return
	}

	// Retry a truncated response once with EDNS0.
	if ipRec.RawHeader.Truncated && len(req.msg.Additionals) == 0 {
		opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
		common.Must(opt.Header.SetEDNS0(1350, 0xfe00, true))
		msg := *req.msg
		msg.Additionals = []dnsmessage.Resource{opt}
		msg.ID = s.newReqID()
		retry := *req
		retry.msg = &msg
		if err := s.sendRequest(&retry); err != nil {
			errors.LogErrorInner(ctx, err, s.Name(), " failed to pack DNS retry")
		}
		return
	}

	s.cacheController.updateRecord(&req.dnsRequest, ipRec)
}

func (s *ClassicNameServer) newReqID() uint16 {
	return uint16(atomic.AddUint32(&s.reqID, 1))
}

// getCacheController implements CachedNameserver.
func (s *ClassicNameServer) getCacheController() *CacheController {
	return s.cacheController
}

// sendQuery implements CachedNameserver.
func (s *ClassicNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns_feature.IPOption) {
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

	for _, req := range reqs {
		if err := s.sendRequest(&udpDnsRequest{dnsRequest: *req, ctx: ctx}); err != nil {
			errors.LogErrorInner(ctx, err, "failed to pack dns query")
			if noResponseErrCh != nil {
				noResponseErrCh <- err
			}
			return
		}
	}
}

// QueryIP implements Server.
func (s *ClassicNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
