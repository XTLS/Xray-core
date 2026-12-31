package dbwire

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const poolSize = 8

var errRESP = errors.New("invalid Redis response")

type redisConn struct {
	net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	last time.Time
}

// RedisClient owns the connections returned by dial, including authentication.
type RedisClient struct {
	dial   func(context.Context) (net.Conn, error)
	auth   []string
	db     uint32
	slots  chan struct{}
	idle   chan *redisConn
	mu     sync.RWMutex
	closed bool
	ctx    context.Context
	cancel context.CancelFunc
}

// NewRedis is lazy. The caller supplies the transport, including any TLS handshake.
func NewRedis(dial func(context.Context) (net.Conn, error), secrets []string, db uint32) *RedisClient {
	ctx, cancel := context.WithCancel(context.Background())
	return &RedisClient{
		ctx: ctx, cancel: cancel,
		dial: dial, auth: append([]string{"AUTH"}, secrets...), db: db,
		slots: make(chan struct{}, poolSize), idle: make(chan *redisConn, poolSize),
	}
}

func (c *RedisClient) Close() error {
	// Interrupt pending I/O before waiting for all checked-out slots.
	c.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.idle)
		for p := range c.idle {
			p.Close()
		}
	}
	return nil
}

func (c *RedisClient) acquire(ctx context.Context) (*redisConn, error) {
	select {
	case p := <-c.idle:
		if time.Since(p.last) >= time.Minute {
			p.Close()
			break
		}
		if time.Since(p.last) < time.Second {
			return p, nil
		}
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if p.run(probe, []string{"PING"}, nil, status("PONG")) == nil {
			return p, nil
		}
		p.Close()
	default:
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	p := &redisConn{Conn: raw, r: bufio.NewReader(raw), w: bufio.NewWriter(raw)}
	err = p.run(ctx, c.auth, nil, status("OK"))
	if err == nil && c.db != 0 {
		err = p.run(ctx, []string{"SELECT", strconv.FormatUint(uint64(c.db), 10)}, nil, status("OK"))
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return p, nil
}

func (c *RedisClient) do(ctx context.Context, args []string, data []byte, read func(*redisConn) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	defer context.AfterFunc(c.ctx, cancel)()
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.closed || c.ctx.Err() != nil {
		return net.ErrClosed
	}
	p, err := c.acquire(ctx)
	if err != nil {
		return err
	}
	if err = p.run(ctx, args, data, read); err != nil {
		p.Close()
		return err
	}
	p.last = time.Now()
	c.idle <- p
	return nil
}

func (p *redisConn) run(ctx context.Context, args []string, data []byte, read func(*redisConn) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := p.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { p.Close() })
	n := len(args)
	if data != nil {
		n++
	}
	p.w.WriteString("*" + strconv.Itoa(n) + "\r\n")
	for _, arg := range args {
		p.w.WriteString("$" + strconv.Itoa(len(arg)) + "\r\n")
		p.w.WriteString(arg)
		p.w.WriteString("\r\n")
	}
	if data != nil {
		p.w.WriteString("$" + strconv.Itoa(len(data)) + "\r\n")
		p.w.Write(data)
		p.w.WriteString("\r\n")
	}
	err := p.w.Flush()
	if err == nil {
		err = read(p)
	}
	if !stop() {
		return ctx.Err()
	}
	if err == nil && p.r.Buffered() != 0 {
		return errRESP
	}
	return err
}

// Never include server text: it can contain arguments or credentials.
func (p *redisConn) line(kind byte) (string, error) {
	b, err := p.r.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	if len(b) < 3 || b[len(b)-2] != '\r' {
		return "", errRESP
	}
	if b[0] == '-' {
		code, _, _ := strings.Cut(string(b[1:len(b)-2]), " ")
		switch code {
		case "WRONGPASS", "NOAUTH", "NOPERM", "READONLY", "OOM", "MOVED", "ASK", "WRONGTYPE":
			return "", errors.New("Redis rejected command: " + code)
		}
		return "", errors.New("Redis rejected command")
	}
	if b[0] != kind {
		return "", errRESP
	}
	return string(b[1 : len(b)-2]), nil
}

func status(want string) func(*redisConn) error {
	return func(p *redisConn) error {
		s, err := p.line('+')
		if err == nil && s != want {
			return errRESP
		}
		return err
	}
}

func (p *redisConn) number(kind byte) (int, error) {
	s, err := p.line(kind)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, errRESP
	}
	return n, nil
}

func (p *redisConn) bulk(limit int) ([]byte, error) {
	n, err := p.number('$')
	if err != nil || n == -1 {
		return nil, err
	}
	if n < 0 || n > limit {
		return nil, errRESP
	}
	b := make([]byte, n+2)
	if _, err = io.ReadFull(p.r, b); err != nil {
		return nil, err
	}
	if b[n] != '\r' || b[n+1] != '\n' {
		return nil, errRESP
	}
	return b[:n], nil
}

// Exec expects an integer reply.
func (c *RedisClient) Exec(ctx context.Context, args ...string) error {
	return c.do(ctx, args, nil, integer)
}

func integer(p *redisConn) error { _, err := p.number(':'); return err }

// Put appends a binary argument, including empty payloads, without copying it to a string.
func (c *RedisClient) Put(ctx context.Context, data []byte, args ...string) error {
	if data == nil {
		data = []byte{}
	}
	return c.do(ctx, args, data, integer)
}

// Get returns nil for a missing field, distinct from an empty value.
func (c *RedisClient) Get(ctx context.Context, key, field string, limit int) (data []byte, err error) {
	err = c.do(ctx, []string{"HGET", key, field}, nil, func(p *redisConn) error {
		var e error
		data, e = p.bulk(limit)
		return e
	})
	return
}

// Names reads a flat list of short keys. Bound both count and total size.
func (c *RedisClient) Names(ctx context.Context, args ...string) (names []string, err error) {
	err = c.do(ctx, args, nil, func(p *redisConn) error {
		n, e := p.number('*')
		if e != nil {
			return e
		}
		if n < 0 || n > 1<<20 {
			return errRESP
		}
		budget := 32 << 20
		for range n {
			b, e := p.bulk(min(512, budget))
			if e != nil {
				return e
			}
			if len(b) == 0 {
				return errRESP
			}
			budget -= len(b)
			names = append(names, string(b))
		}
		return nil
	})
	return
}
