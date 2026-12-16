package dispatcher

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

type chunkReader struct {
	chunks [][]byte
	reads  int
}

func (r *chunkReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.ReadMultiBufferTimeout(0)
}

func (r *chunkReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	if r.reads >= len(r.chunks) {
		return nil, io.EOF
	}
	chunk := r.chunks[r.reads]
	r.reads++
	return buf.MergeBytes(nil, chunk), nil
}

func captureClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	client, server := stdnet.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tls.Client(client, &tls.Config{ServerName: sni}).Handshake()
	}()
	defer func() {
		client.Close()
		server.Close()
		<-done
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(server, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(binary.BigEndian.Uint16(hdr[3:5])))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

func fragmentTLSRecord(rec []byte, step int) []byte {
	var out []byte
	for data := rec[5:]; len(data) > 0; {
		n := min(step, len(data))
		out = append(out, rec[0], rec[1], rec[2], byte(n>>8), byte(n))
		out = append(out, data[:n]...)
		data = data[n:]
	}
	return out
}

func splitBytes(b []byte, size int) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		n := min(size, len(b))
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}

func TestSnifferFragmentedTLS(t *testing.T) {
	ctx := context.WithValue(context.Background(), core.XrayKey(1), new(core.Instance))
	single := captureClientHello(t, "example.com")
	// Deliver the first three 2-byte records individually (7 bytes each), then the rest in 256-byte chunks.
	xrayFrag := fragmentTLSRecord(single, 2)
	xrayChunks := append([][]byte{xrayFrag[:7], xrayFrag[7:14], xrayFrag[14:21]}, splitBytes(xrayFrag[21:], 256)...)

	cases := []struct {
		name   string
		wire   []byte
		chunks [][]byte
	}{
		{"single record across reads", single, splitBytes(single, 128)},
		{"multi-record Xray fragment across reads", xrayFrag, xrayChunks},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cr := &cachedReader{reader: &chunkReader{chunks: tc.chunks}}
			defer cr.Interrupt()

			res, err := sniffer(ctx, cr, false, net.Network_TCP)
			if err != nil {
				t.Fatalf("sniffer: %v", err)
			}
			if res.Protocol() != "tls" || res.Domain() != "example.com" {
				t.Fatalf("got (%q, %q), want (tls, example.com)", res.Protocol(), res.Domain())
			}

			mb, err := cr.ReadMultiBuffer()
			if err != nil {
				t.Fatalf("ReadMultiBuffer: %v", err)
			}
			defer buf.ReleaseMulti(mb)
			got := make([]byte, mb.Len())
			mb.Copy(got)
			if !bytes.Equal(got, tc.wire) {
				t.Fatalf("cached bytes mismatch: got %d, want %d", len(got), len(tc.wire))
			}
		})
	}
}

func TestSnifferStopsWhenPayloadFull(t *testing.T) {
	ctx := context.WithValue(context.Background(), core.XrayKey(1), new(core.Instance))
	// Build a valid TLS ClientHello header declaring a 40000-byte handshake (> 32 KiB sniffer buffer)
	// delivered as 1000-byte records so SniffTLS keeps requesting more data until payload fills.
	var wire []byte
	for i := 0; len(wire) < 40960; i++ {
		rec := make([]byte, 5+1000)
		rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
		binary.BigEndian.PutUint16(rec[3:5], 1000)
		if i == 0 {
			rec[5], rec[6], rec[7], rec[8] = 0x01, 0x00, 0x9c, 0x40 // 40000 bytes
			rec[9], rec[10] = 0x03, 0x03
		}
		wire = append(wire, rec...)
	}

	r := &chunkReader{chunks: splitBytes(wire, 4096)}
	cr := &cachedReader{reader: r}
	defer cr.Interrupt()

	if _, err := sniffer(ctx, cr, false, net.Network_TCP); err != errSniffingTimeout {
		t.Fatalf("err=%v, want errSniffingTimeout", err)
	}
	if r.reads != 8 {
		t.Fatalf("reads=%d, want 8", r.reads)
	}
}
