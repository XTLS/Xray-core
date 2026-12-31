package kcp

import (
	"context"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/kcp/fec"
)

// Look up the conversation before decoding. A repair alone is not a valid
// connection opener; hold at most a small number of pending decoders so a
// lost first packet can still be repaired without opening a stream per ESI.
type pendingLink struct {
	id   ConnectionID
	link *fecLink
}

func (l *Listener) receiveFEC(raw []byte, src net.Destination) {
	if len(raw) > int(l.config.Mtu) {
		return
	}
	h, _, err := fec.ParseHeader(raw)
	if err != nil {
		return
	}
	id := ConnectionID{Remote: src.Address, Port: src.Port, Conv: h.Conversation}
	l.Lock()
	defer l.Unlock()
	c := l.sessions[id]
	if h.Codec != l.fec.kind || int(h.DataShards) != l.fec.k || int(h.ParityShards) != l.fec.p {
		errors.LogError(l.ctx, "mKCP FEC configuration mismatch from ", src)
		if c != nil {
			c.SetState(StateTerminated)
		}
		return
	}
	if c != nil {
		if segments := c.decodeFEC(raw); len(segments) > 0 {
			c.Input(segments)
		}
		return
	}
	if h.Feedback {
		return
	}
	var link *fecLink
	for i, entry := range l.pending {
		if entry.id == id {
			link = entry.link
			l.pending = append(l.pending[:i], l.pending[i+1:]...)
			break
		}
	}
	if link == nil {
		writer := &Writer{id: id, conn: l.conn, dest: &net.UDPAddr{IP: src.Address.IP(), Port: int(src.Port)}, listener: l}
		link, err = newFECLink(*l.fec, int(l.config.Mtu), id.Conv, writer, writer)
		if err != nil {
			return
		}
	}
	segs, err := link.read(raw)
	if err != nil {
		return
	}
	if len(segs) == 0 {
		if len(l.pending) >= 16 {
			l.pending = l.pending[1:]
		}
		l.pending = append(l.pending, pendingLink{id, link})
		return
	}
	if segs[0].Command() == CommandTerminate {
		for _, s := range segs {
			s.Release()
		}
		return
	}
	writer := link.dst.(*Writer)
	c = newConnection(ConnMetadata{LocalAddr: l.conn.LocalAddr(), RemoteAddr: writer.dest, Conversation: id.Conv}, writer, writer, l.config, link)
	l.register(id, c)
	c.Input(segs)
}

func startFEC(ctx context.Context, opts *fecOptions, conn net.Conn, conv uint16, config *Config) (*Connection, error) {
	link, err := newFECLink(*opts, int(config.Mtu), conv, conn, conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return newConnection(ConnMetadata{LocalAddr: conn.LocalAddr(), RemoteAddr: conn.RemoteAddr(), Conversation: conv}, conn, conn, config, link), nil
}
