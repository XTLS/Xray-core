package fragment

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
)

type limitedConn struct {
	net.Conn
	buf   bytes.Buffer
	limit int
	err   error
}

func (c *limitedConn) Write(p []byte) (int, error) {
	if left := c.limit - c.buf.Len(); left < len(p) {
		c.buf.Write(p[:left])
		return left, c.err
	}
	return c.buf.Write(p)
}

func testHelloConfig(delays ...int64) *Config {
	return &Config{
		PacketsTo:  1,
		LengthsMin: []int64{2},
		LengthsMax: []int64{2},
		DelaysMin:  delays,
		DelaysMax:  delays,
	}
}

func TestWriteTLSHello(t *testing.T) {
	// Two bytes of trailing data follow the first TLS record.
	input := []byte{22, 3, 1, 0, 4, 1, 2, 3, 4, 5, 6}
	wire := []byte{22, 3, 1, 0, 2, 1, 2, 22, 3, 1, 0, 2, 3, 4, 5, 6}
	// The second header contributes no input bytes.
	progress := []int{0, 1, 2, 3, 4, 5, 6, 7, 7, 7, 7, 7, 7, 8, 9, 10, 11}
	for mode, delays := range map[string][]int64{"merged": {0}, "separate": {0, 0}} {
		t.Run(mode, func(t *testing.T) {
			cfg := testHelloConfig(delays...)
			for limit, want := range progress {
				raw := &limitedConn{limit: limit, err: io.ErrClosedPipe}
				c := &fragmentConn{Conn: raw, config: cfg}
				wantErr := io.ErrClosedPipe
				if limit == len(wire) {
					// An empty write must leave the first record eligible for splitting.
					if n, err := c.Write(nil); n != 0 || err != nil {
						t.Fatalf("empty write = (%d, %v)", n, err)
					}
					wantErr = nil
				}
				if n, err := c.Write(input); n != want || err != wantErr {
					t.Errorf("limit %d: Write = (%d, %v), want (%d, %v)", limit, n, err, want, wantErr)
				}
				if !bytes.Equal(raw.buf.Bytes(), wire[:limit]) {
					t.Errorf("limit %d: sent %x, want %x", limit, raw.buf.Bytes(), wire[:limit])
				}
			}
		})
	}
}

func TestWriteShort(t *testing.T) {
	cfg := testHelloConfig(0)
	input := []byte{22, 3, 1, 0, 4, 1, 2, 3, 4, 5, 6}
	for _, tc := range []struct {
		data        []byte
		limit, want int
	}{
		{input[:5], 0, 0}, // pass-through
		{input[:6], 3, 3}, // incomplete record
		{input, 10, 7},    // generated header
		{input, 15, 10},   // trailing data
	} {
		c := &fragmentConn{Conn: &limitedConn{limit: tc.limit}, config: cfg}
		if n, err := c.Write(tc.data); n != tc.want || err != io.ErrShortWrite {
			t.Errorf("limit %d: Write = (%d, %v), want (%d, io.ErrShortWrite)", tc.limit, n, err, tc.want)
		}
	}
}

func TestConcurrentWrites(t *testing.T) {
	raw, peer := net.Pipe()
	defer peer.Close()
	c := &fragmentConn{Conn: raw, config: &Config{
		LengthsMin: []int64{1},
		LengthsMax: []int64{1},
		DelaysMin:  []int64{0},
		DelaysMax:  []int64{0},
	}}
	const writers = 16
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			if n, err := c.Write([]byte{byte(i), byte(i)}); n != 2 || err != nil {
				t.Errorf("Write = (%d, %v), want (2, nil)", n, err)
			}
		})
	}
	go func() {
		wg.Wait()
		c.Close()
	}()
	got, err := io.ReadAll(peer)
	if err != nil || len(got) != 2*writers {
		t.Fatalf("ReadAll = (%x, %v), want %d bytes", got, err, 2*writers)
	}
	for i := 0; i < len(got); i += 2 {
		if got[i] != got[i+1] {
			t.Fatalf("interleaved writes: %x", got)
		}
	}
}
