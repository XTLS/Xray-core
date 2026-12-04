package splithttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
)

// HTTP/2 may replay a body after a partial read and close a reader after
// RoundTrip returns. Keep the immutable packet until the request and all
// of its readers have released it.
type replayPacket struct {
	mu   sync.Mutex
	data buf.MultiBuffer
	refs int
}

func newReplayPacket(data buf.MultiBuffer) *replayPacket {
	return &replayPacket{data: data, refs: 1}
}

func (p *replayPacket) open() (io.ReadCloser, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refs == 0 {
		return nil, io.ErrClosedPipe
	}
	p.refs++
	// Buffers.Read advances slice headers. Share only the underlying bytes.
	parts := make(net.Buffers, len(p.data))
	for i, b := range p.data {
		parts[i] = b.Bytes()
	}
	return &packetCursor{packet: p, parts: parts}, nil
}

func (p *replayPacket) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropLocked()
}

func (p *replayPacket) dropLocked() {
	p.refs--
	if p.refs == 0 {
		p.data = buf.ReleaseMulti(p.data)
	}
}

type packetCursor struct {
	packet *replayPacket
	parts  net.Buffers
	closed bool
}

func (c *packetCursor) Read(dst []byte) (int, error) {
	p := c.packet
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	// The HTTP/2 framer retains its largest DATA buffer for the life of
	// the connection. Stream one default HTTP/2 frame per read even when
	// the peer accepts much larger frames.
	const frameSize = 16 << 10
	return c.parts.Read(dst[:min(len(dst), frameSize)])
}

func (c *packetCursor) Close() error {
	p := c.packet
	p.mu.Lock()
	defer p.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.parts = nil
		p.dropLocked()
	}
	return nil
}

func (c *DefaultDialerClient) postHTTP2Body(ctx context.Context, url, sessionID, seq string, payload buf.MultiBuffer) error {
	packet := newReplayPacket(payload)
	defer packet.release()
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), c.transportConfig.GetNormalizedUplinkHTTPMethod(), url, nil)
	if err != nil {
		return err
	}
	req.Header = c.transportConfig.GetRequestHeader()
	req.ContentLength = int64(payload.Len())
	req.Body, _ = packet.open()
	req.GetBody = packet.open
	c.transportConfig.applyPacketMeta(req, sessionID, seq)
	resp, err := c.client.Do(req)
	if err != nil {
		c.closed.Store(true)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("bad status code:", resp.Status)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}
