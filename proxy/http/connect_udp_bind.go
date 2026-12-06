package http

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/apernet/quic-go/quicvarint"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Bound UDP proxying (draft-ietf-masque-connect-udp-listen) with host name
// registrations (draft-shkret-masque-bound-udp-ext).

const (
	capsuleTypeDatagram          = 0x00
	capsuleTypeCompressionAssign = 0x11
	capsuleTypeCompressionAck    = 0x12
	capsuleTypeCompressionClose  = 0x13
	// Provisional values of draft-shkret-masque-bound-udp-ext.
	capsuleTypeContextError   = 0x1a3b0e01
	capsuleTypeContextAddress = 0x1a3b0e02

	bindIPVersionUncompressed = 0
	bindIPVersion4            = 4
	bindIPVersion6            = 6
	bindIPVersionHostname     = 255

	bindErrorDuplicateTarget = 0x06

	maxDatagramCapsule = 65535 + 64
	maxControlCapsule  = 1024
)

func (c *Client) processConnectUDPBind(ctx context.Context, link *transport.Link, dialer internet.Dialer, target net.Destination) error {
	header, err := fillRequestHeader(ctx, c.header)
	if err != nil {
		return errors.New("failed to fill out header").Base(err)
	}
	server := c.server
	var conn net.Conn
	var reader *bufio.Reader
	var hostnames bool
	if err := retry.ExponentialBackoff(5, 100).On(func() error {
		var err error
		conn, reader, hostnames, err = setUpConnectUDPBind(ctx, server.Destination, server.User, dialer, header)
		return err
	}); err != nil {
		return errors.New("failed to find an available destination").Base(err)
	}
	defer conn.Close()
	if target.Address.Family().IsDomain() && !hostnames {
		return errors.New("proxy does not resolve host names: ", target)
	}

	p := c.policyManager.ForLevel(0)
	if server.User != nil {
		p = c.policyManager.ForLevel(server.User.Level)
	}
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, p.Timeouts.ConnectionIdle)

	bindConn := newBindConn(ctx, conn, hostnames, target)
	requestFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, bindConn, buf.UpdateActivity(timer))
	}
	responseFunc := func() error {
		defer timer.SetTimeout(p.Timeouts.UplinkOnly)
		return buf.Copy(&bindReader{bindConn: bindConn, reader: reader}, link.Writer, buf.UpdateActivity(timer))
	}
	responseDonePost := task.OnSuccess(responseFunc, task.Close(link.Writer))
	if err := task.Run(ctx, requestFunc, responseDonePost); err != nil {
		return errors.New("connection ends").Base(err)
	}
	return nil
}

func setUpConnectUDPBind(ctx context.Context, dest net.Destination, user *protocol.MemoryUser, dialer internet.Dialer, header []*Header) (net.Conn, *bufio.Reader, bool, error) {
	rawConn, err := dialer.Dial(ctx, dest)
	if err != nil {
		return nil, nil, false, err
	}
	nextProto := ""
	switch tlsConn := stat.TryUnwrapStatsConn(rawConn).(type) {
	case *tls.Conn:
		err = tlsConn.HandshakeContext(ctx)
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	case *tls.UConn:
		err = tlsConn.HandshakeContext(ctx)
		nextProto = tlsConn.ConnectionState().NegotiatedProtocol
	}
	if err != nil {
		rawConn.Close()
		return nil, nil, false, err
	}
	if nextProto != "" && nextProto != "http/1.1" {
		rawConn.Close()
		return nil, nil, false, errors.New("connect-udp-bind requires HTTP/1.1, negotiated ", nextProto)
	}

	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/.well-known/masque/udp/*/*/", RawPath: "/.well-known/masque/udp/%2A/%2A/"},
		Header: make(http.Header),
		Host:   dest.NetAddr(),
	}
	if user != nil && user.Account != nil {
		account := user.Account.(*Account)
		auth := account.GetUsername() + ":" + account.GetPassword()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	for _, h := range header {
		req.Header.Set(h.Key, h.Value)
	}
	utils.TryDefaultHeadersWith(req.Header, "nav")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "connect-udp")
	req.Header.Set("Capsule-Protocol", "?1")
	req.Header.Set("Connect-UDP-Bind", "?1")
	req.Header.Set("Connect-UDP-Bind-Hostnames", "?1")
	if err := req.Write(rawConn); err != nil {
		rawConn.Close()
		return nil, nil, false, err
	}
	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		rawConn.Close()
		return nil, nil, false, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		rawConn.Close()
		return nil, nil, false, errors.New("Proxy responded with non 101 code: " + resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "connect-udp") || !structuredTrue(resp.Header.Get("Connect-UDP-Bind")) {
		rawConn.Close()
		return nil, nil, false, errors.New("proxy does not support connect-udp-bind")
	}
	return rawConn, reader, structuredTrue(resp.Header.Get("Connect-UDP-Bind-Hostnames")), nil
}

func structuredTrue(value string) bool {
	item, _, _ := strings.Cut(value, ";")
	return strings.TrimSpace(item) == "?1"
}

type bindContext struct {
	id        uint64
	target    net.Destination
	address   net.Destination
	errorCode uint64
	hasError  bool
	acked     bool
	closed    bool
}

type bindConn struct {
	ctx       context.Context
	writer    io.Writer
	hostnames bool
	target    net.Destination

	access       sync.Mutex
	nextID       uint64
	uncompressed uint64
	assigned     bool
	targets      map[net.Destination]*bindContext
	contexts     map[uint64]*bindContext
}

func newBindConn(ctx context.Context, writer io.Writer, hostnames bool, target net.Destination) *bindConn {
	c := &bindConn{
		ctx:       ctx,
		writer:    writer,
		hostnames: hostnames,
		target:    target,
		nextID:    2,
		targets:   make(map[net.Destination]*bindContext),
		contexts:  make(map[uint64]*bindContext),
	}
	// The uncompressed context carries datagrams to an address until its own
	// context is acknowledged, and datagrams from senders without a context.
	c.uncompressed = c.allocateID()
	c.contexts[c.uncompressed] = &bindContext{id: c.uncompressed}
	return c
}

func (c *bindConn) allocateID() uint64 {
	id := c.nextID
	c.nextID += 2
	return id
}

// WriteMultiBuffer implements buf.Writer.
func (c *bindConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		dest := c.target
		if b.UDP != nil {
			dest = *b.UDP
		}
		if err := c.writePacket(b.Bytes(), dest); err != nil {
			return err
		}
	}
	return nil
}

func (c *bindConn) writePacket(payload []byte, dest net.Destination) error {
	dest = net.UDPDestination(dest.Address, dest.Port)
	if dest.Address.Family().IsDomain() {
		if !c.hostnames || len(dest.Address.Domain()) > 253 {
			errors.LogInfo(c.ctx, "connect-udp-bind: dropping packet to ", dest)
			return nil
		}
	}
	c.access.Lock()
	defer c.access.Unlock()
	var capsules []byte
	if !c.assigned {
		capsules = appendUncompressedAssignCapsule(capsules, c.uncompressed)
		c.assigned = true
	}
	target := c.targets[dest]
	if target == nil {
		target = &bindContext{id: c.allocateID(), target: dest}
		c.targets[dest] = target
		c.contexts[target.id] = target
		capsules = appendAssignCapsule(capsules, target.id, dest)
	}
	if target.closed {
		return nil
	}
	contextID := target.id
	var address *net.Destination
	if !target.acked && !dest.Address.Family().IsDomain() && c.uncompressed != 0 {
		contextID = c.uncompressed
		address = &dest
	}
	capsules = appendDatagramCapsule(capsules, contextID, address, payload)
	_, err := c.writer.Write(capsules)
	return err
}

type bindReader struct {
	*bindConn
	reader *bufio.Reader
}

// ReadMultiBuffer implements buf.Reader.
func (r *bindReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		capsuleType, err := quicvarint.Read(r.reader)
		if err != nil {
			return nil, err
		}
		length, err := quicvarint.Read(r.reader)
		if err != nil {
			return nil, err
		}
		switch capsuleType {
		case capsuleTypeDatagram:
			if length > maxDatagramCapsule {
				return nil, errors.New("datagram capsule too large: ", length)
			}
			if mb, err := r.readDatagram(int(length)); mb != nil || err != nil {
				return mb, err
			}
		case capsuleTypeCompressionAssign, capsuleTypeCompressionAck, capsuleTypeCompressionClose,
			capsuleTypeContextError, capsuleTypeContextAddress:
			if length > maxControlCapsule {
				return nil, errors.New("capsule too large: ", length)
			}
			body := make([]byte, length)
			if _, err := io.ReadFull(r.reader, body); err != nil {
				return nil, err
			}
			if err := r.handleControl(capsuleType, body); err != nil {
				return nil, err
			}
		default:
			if _, err := r.reader.Discard(int(length)); err != nil {
				return nil, err
			}
		}
	}
}

func (r *bindReader) readDatagram(length int) (buf.MultiBuffer, error) {
	body := make([]byte, length)
	if _, err := io.ReadFull(r.reader, body); err != nil {
		return nil, err
	}
	contextID, n, err := quicvarint.Parse(body)
	if err != nil {
		return nil, errors.New("malformed datagram capsule")
	}
	body = body[n:]
	r.access.Lock()
	var source *net.Destination
	if contextID == r.uncompressed {
		if address, n := decodeBindAddress(body); n > 0 {
			source = &address
			body = body[n:]
		}
	} else if target := r.contexts[contextID]; target != nil {
		source = &target.target
	}
	r.access.Unlock()
	if source == nil {
		return nil, nil
	}
	var mb buf.MultiBuffer
	for len(body) > 0 || mb == nil {
		b := buf.New()
		n, _ := b.Write(body)
		body = body[n:]
		b.UDP = source
		mb = append(mb, b)
	}
	return mb, nil
}

func (c *bindConn) handleControl(capsuleType uint64, body []byte) error {
	contextID, n, err := quicvarint.Parse(body)
	if err != nil {
		return errors.New("malformed capsule ", capsuleType)
	}
	body = body[n:]
	c.access.Lock()
	defer c.access.Unlock()
	target := c.contexts[contextID]
	switch capsuleType {
	case capsuleTypeCompressionAssign:
		return c.handleAssign(contextID, body)
	case capsuleTypeCompressionAck:
		if target != nil {
			target.acked = true
		}
	case capsuleTypeCompressionClose:
		if target == nil {
			return nil
		}
		delete(c.contexts, contextID)
		target.closed = true
		if contextID == c.uncompressed {
			c.uncompressed = 0
		}
		if target.hasError && target.errorCode == bindErrorDuplicateTarget && target.address.IsValid() {
			// The name resolved to an address another context already reaches.
			for _, other := range c.contexts {
				if other.target == target.address || other.address == target.address {
					c.targets[target.target] = other
					break
				}
			}
		}
	case capsuleTypeContextError:
		if errorCode, _, err := quicvarint.Parse(body); err == nil && target != nil {
			target.errorCode = errorCode
			target.hasError = true
		}
	case capsuleTypeContextAddress:
		if address, n := decodeBindAddress(body); n > 0 && target != nil {
			target.address = address
		}
	}
	return nil
}

func (c *bindConn) handleAssign(contextID uint64, body []byte) error {
	if contextID%2 == 0 {
		return errors.New("proxy assigned client context ID ", contextID)
	}
	address, n := decodeBindAddress(body)
	if n == 0 || n != len(body) || c.contexts[contextID] != nil {
		_, err := c.writer.Write(appendIDCapsule(nil, capsuleTypeCompressionClose, contextID))
		return err
	}
	assigned := &bindContext{id: contextID, target: address, acked: true}
	c.contexts[contextID] = assigned
	if existing := c.targets[address]; existing == nil || existing.closed {
		c.targets[address] = assigned
	}
	_, err := c.writer.Write(appendIDCapsule(nil, capsuleTypeCompressionAck, contextID))
	return err
}

func appendCapsuleHeader(b []byte, capsuleType uint64, length int) []byte {
	return quicvarint.Append(quicvarint.Append(b, capsuleType), uint64(length))
}

func bindAddressLength(address net.Destination) int {
	if address.Address.Family().IsIPv4() {
		return 1 + 4 + 2
	}
	return 1 + 16 + 2
}

func appendBindAddress(b []byte, address net.Destination) []byte {
	if ip := address.Address.IP().To4(); ip != nil {
		b = append(b, bindIPVersion4)
		b = append(b, ip...)
	} else {
		b = append(b, bindIPVersion6)
		b = append(b, address.Address.IP().To16()...)
	}
	return binary.BigEndian.AppendUint16(b, address.Port.Value())
}

func decodeBindAddress(b []byte) (net.Destination, int) {
	if len(b) == 0 {
		return net.Destination{}, 0
	}
	var addressLength int
	switch b[0] {
	case bindIPVersion4:
		addressLength = 4
	case bindIPVersion6:
		addressLength = 16
	default:
		return net.Destination{}, 0
	}
	if len(b) < 1+addressLength+2 {
		return net.Destination{}, 0
	}
	address := net.IPAddress(b[1 : 1+addressLength])
	port := net.Port(binary.BigEndian.Uint16(b[1+addressLength:]))
	return net.UDPDestination(address, port), 1 + addressLength + 2
}

func appendUncompressedAssignCapsule(b []byte, contextID uint64) []byte {
	b = appendCapsuleHeader(b, capsuleTypeCompressionAssign, quicvarint.Len(contextID)+1)
	b = quicvarint.Append(b, contextID)
	return append(b, bindIPVersionUncompressed)
}

func appendAssignCapsule(b []byte, contextID uint64, target net.Destination) []byte {
	if target.Address.Family().IsDomain() {
		domain := target.Address.Domain()
		b = appendCapsuleHeader(b, capsuleTypeCompressionAssign, quicvarint.Len(contextID)+1+1+len(domain)+2)
		b = quicvarint.Append(b, contextID)
		b = append(b, bindIPVersionHostname, byte(len(domain)))
		b = append(b, domain...)
		return binary.BigEndian.AppendUint16(b, target.Port.Value())
	}
	b = appendCapsuleHeader(b, capsuleTypeCompressionAssign, quicvarint.Len(contextID)+bindAddressLength(target))
	b = quicvarint.Append(b, contextID)
	return appendBindAddress(b, target)
}

func appendIDCapsule(b []byte, capsuleType uint64, contextID uint64) []byte {
	b = appendCapsuleHeader(b, capsuleType, quicvarint.Len(contextID))
	return quicvarint.Append(b, contextID)
}

func appendDatagramCapsule(b []byte, contextID uint64, address *net.Destination, payload []byte) []byte {
	length := quicvarint.Len(contextID) + len(payload)
	if address != nil {
		length += bindAddressLength(*address)
	}
	b = appendCapsuleHeader(b, capsuleTypeDatagram, length)
	b = quicvarint.Append(b, contextID)
	if address != nil {
		b = appendBindAddress(b, *address)
	}
	return append(b, payload...)
}
