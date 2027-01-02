// Package websocket is a WebSocket client that looks like a browser, and a server for it.
package websocket

import (
	"bufio"
	"compress/flate"
	"encoding/binary"
	"io"
	"math/bits"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/bytespool"
	"github.com/xtls/xray-core/common/errors"
)

const (
	opContinuation = 0
	opText         = 1
	opBinary       = 2
	opClose        = 8
	opPing         = 9
	opPong         = 10

	finBit  = 1 << 7
	rsv1Bit = 1 << 6 // the message is compressed
	maskBit = 1 << 7
)

// Conn is a stream of bytes in the binary and text messages of a WebSocket connection.
type Conn struct {
	net.Conn
	reader  *bufio.Reader
	client  bool
	firefox bool

	left uint64 // of the current frame
	fin  bool   // it is the last one of its message
	mask uint32

	compressed bool // the current message
	inflater   io.Reader
	window     []byte // what it gave last, at least 32 KiB of it

	reading   sync.Mutex
	ended     atomic.Bool // the peer sent a close frame
	writing   sync.Mutex
	closed    bool // for writing
	answering atomic.Bool
	closing   atomic.Pointer[time.Timer] // set by Close, for a peer that is gone
}

// Read returns io.EOF after a close frame of a normal end.
func (c *Conn) Read(b []byte) (int, error) {
	c.reading.Lock()
	defer c.reading.Unlock()
	if c.closing.Load() != nil {
		return 0, io.ErrClosedPipe
	}
	return c.read(b)
}

func (c *Conn) read(b []byte) (int, error) {
	for {
		if c.compressed {
			n, err := c.inflater.Read(b)
			c.window = append(c.window, b[:n]...)
			if len(c.window) > 64<<10 {
				c.window = append(c.window[:0], c.window[len(c.window)-32<<10:]...)
			}
			if err == io.EOF { // The message may go on after its final block
				_, err = io.Copy(io.Discard, message{c})
				c.compressed = false
			}
			if n > 0 || err != nil || len(b) == 0 {
				return n, err
			}
			continue
		}
		if c.left > 0 {
			return c.readPayload(b)
		}
		if err := c.nextFrame(); err != nil {
			return 0, err
		}
	}
}

func (c *Conn) readPayload(b []byte) (int, error) {
	n, err := c.reader.Read(b[:min(uint64(len(b)), c.left)])
	c.mask = xor(b[:n], c.mask)
	c.left -= uint64(n)
	return n, unexpectedEOF(err)
}

// unexpectedEOF is for a connection that ended without a close frame.
func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// nextFrame reads the header of the next data frame, it answers the control frames before it.
func (c *Conn) nextFrame() error {
	for {
		h, err := c.reader.Peek(2)
		if err != nil {
			return unexpectedEOF(err)
		}
		if timer := c.closing.Load(); timer != nil {
			timer.Reset(time.Minute) // the peer is still there
		}
		n, size, masked := 2, uint64(h[1]&^maskBit), h[1]&maskBit != 0
		switch size {
		case 126:
			n = 4
		case 127:
			n = 10
		}
		if masked {
			n += 4
		}
		if h, err = c.reader.Peek(n); err != nil {
			return unexpectedEOF(err)
		}
		switch size {
		case 126:
			size = uint64(binary.BigEndian.Uint16(h[2:]))
		case 127:
			size = binary.BigEndian.Uint64(h[2:])
		}
		c.mask = 0
		if masked {
			c.mask = binary.LittleEndian.Uint32(h[n-4:])
		}
		first := h[0]
		c.reader.Discard(n)

		switch first & 0xf {
		case opText, opBinary:
			if c.compressed {
				return errors.New("new message inside a compressed one")
			}
			if c.client && first&rsv1Bit != 0 {
				if c.inflater == nil {
					c.inflater = flate.NewReader(nil)
				}
				c.inflater.(flate.Resetter).Reset(io.MultiReader(message{c}, strings.NewReader(messageEnd)), c.window)
				c.compressed = true
			}
			fallthrough
		case opContinuation:
			c.left, c.fin = size, first&finBit != 0
			return nil
		}
		if size > 125 {
			return errors.New("too long control frame")
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return unexpectedEOF(err)
		}
		xor(payload, c.mask)
		switch first & 0xf {
		case opPing:
			c.answer(opPong, payload)
		case opClose:
			c.ended.Store(true)
			c.answer(opClose, payload)
			if size >= 2 && binary.BigEndian.Uint16(payload) != 1000 {
				return errors.New("closed with ", binary.BigEndian.Uint16(payload))
			}
			return io.EOF
		}
	}
}

// answer doesn't block the reading: a write may wait until the peer reads, and the peer until we do.
// Only one is on its way, it's fine to skip a pong.
func (c *Conn) answer(op byte, payload []byte) {
	if c.answering.CompareAndSwap(false, true) {
		go func() {
			c.writeFrame(op, buf.MultiBuffer{buf.FromBytes(payload)}, len(payload))
			c.answering.Store(false)
		}()
	}
}

// messageEnd is what permessage-deflate cuts off from the end of a message, and an empty final block.
const messageEnd = "\x00\x00\xff\xff\x01\x00\x00\xff\xff"

// message reads the rest of a compressed message.
type message struct{ *Conn }

func (m message) Read(b []byte) (int, error) {
	for m.left == 0 {
		if m.fin {
			return 0, io.EOF
		}
		if err := m.nextFrame(); err != nil {
			return 0, unexpectedEOF(err)
		}
	}
	return m.readPayload(b)
}

// Write sends b as one binary message.
func (c *Conn) Write(b []byte) (int, error) {
	if _, err := c.writeFrame(opBinary, buf.MultiBuffer{buf.FromBytes(b)}, len(b)); err != nil {
		return 0, err
	}
	return len(b), nil
}

// WriteMultiBuffer sends mb in binary messages of up to 64 KiB, Chrome cuts longer ones into frames.
func (c *Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	var err error
	for err == nil && !mb.IsEmpty() {
		mb, err = c.writeFrame(opBinary, mb, 64<<10)
	}
	buf.ReleaseMulti(mb)
	return err
}

// WriteText sends b as one text message.
func (c *Conn) WriteText(b []byte) error {
	_, err := c.writeFrame(opText, buf.MultiBuffer{buf.FromBytes(b)}, len(b))
	return err
}

func (c *Conn) Ping() error {
	_, err := c.writeFrame(opPing, nil, 0)
	return err
}

// writeFrame sends up to size bytes of mb and returns the rest.
func (c *Conn) writeFrame(op byte, mb buf.MultiBuffer, size int) (buf.MultiBuffer, error) {
	b := bytespool.Alloc(16 << 10) // a full TLS record
	defer bytespool.Free(b)
	size = min(size, int(mb.Len()))
	b[0] = finBit | op
	n := 2
	switch {
	case size < 126:
		b[1] = byte(size)
	case size < 1<<16:
		b[1] = 126
		binary.BigEndian.PutUint16(b[2:], uint16(size))
		n = 4
	default:
		b[1] = 127
		binary.BigEndian.PutUint64(b[2:], uint64(size))
		n = 10
	}
	var mask uint32
	if c.client {
		b[1] |= maskBit
		mask = rand.Uint32()
		binary.LittleEndian.PutUint32(b[n:], mask)
		n += 4
	}

	c.writing.Lock()
	defer c.writing.Unlock()
	if c.closed {
		return mb, io.ErrClosedPipe
	}
	c.closed = true // until all of it is written, nothing can follow a part of a frame

	if c.firefox && size > 1000 { // more than its kCopyBreak, the header has a TLS record of its own then
		if _, err := c.Conn.Write(b[:n]); err != nil {
			return mb, err
		}
		n = 0
	}
	for {
		var k int
		mb, k = buf.SplitBytes(mb, b[n:min(n+size, len(b))])
		mask = xor(b[n:n+k], mask)
		if _, err := c.Conn.Write(b[:n+k]); err != nil {
			return mb, err
		}
		if size -= k; size == 0 {
			break
		}
		n = 0
	}
	c.closed = op == opClose
	return mb, nil
}

// Close sends a close frame without a status, like browsers do. The socket stays open until the peer has sent its one
// too, or nothing for a minute: what comes to a closed socket, like a PING, resets the connection, and the peer loses
// what is still on its way.
func (c *Conn) Close() error {
	timer := time.AfterFunc(time.Minute, func() { c.Conn.Close() })
	if !c.closing.CompareAndSwap(nil, timer) {
		timer.Stop()
		return nil
	}
	defer time.AfterFunc(5*time.Second, func() { c.Conn.Close() }).Stop()
	if _, err := c.writeFrame(opClose, nil, 0); err != nil || c.ended.Load() {
		timer.Stop()
		return c.Conn.Close()
	}
	go func() {
		c.reading.Lock()
		defer c.reading.Unlock()
		for b := make([]byte, 1024); !c.ended.Load(); {
			n, err := c.read(b)
			if err != nil || n > 0 && c.client { // a client that cancels a download doesn't take the rest of it
				break
			}
		}
		timer.Stop()
		c.Conn.Close()
	}()
	return nil
}

// xor applies mask to b and returns the mask for the bytes after it.
func xor(b []byte, mask uint32) uint32 {
	if mask == 0 {
		return 0
	}
	m := uint64(mask)<<32 | uint64(mask)
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)^m)
		b = b[8:]
	}
	for i := range b {
		b[i] ^= byte(mask)
		mask = bits.RotateLeft32(mask, -8)
	}
	return mask
}
