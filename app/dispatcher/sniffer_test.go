package dispatcher

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

type chunkedTimeoutReader struct {
	chunks [][]byte
	index  int
	reads  int
}

func (r *chunkedTimeoutReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return r.ReadMultiBufferTimeout(0)
}

func (r *chunkedTimeoutReader) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	r.reads++
	if r.index >= len(r.chunks) {
		return nil, io.EOF
	}
	chunk := r.chunks[r.index]
	r.index++
	return buf.MergeBytes(nil, chunk), nil
}

func buildTestTLSClientHello(sni string, keyShareLen int) []byte {
	var exts []byte
	if keyShareLen > 0 {
		exts = binary.BigEndian.AppendUint16(exts, 0x0033)
		exts = binary.BigEndian.AppendUint16(exts, uint16(keyShareLen))
		ks := make([]byte, keyShareLen)
		for i := range ks {
			ks[i] = byte(i%251 + 1)
		}
		exts = append(exts, ks...)
	}
	host := []byte(sni)
	listLen := 3 + len(host)
	exts = binary.BigEndian.AppendUint16(exts, 0x0000)
	exts = binary.BigEndian.AppendUint16(exts, uint16(2+listLen))
	exts = binary.BigEndian.AppendUint16(exts, uint16(listLen))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(host)))
	exts = append(exts, host...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

func frameTestTLSRecords(hs []byte, splitSizes ...int) []byte {
	var out []byte
	pos := 0
	for _, sz := range splitSizes {
		if pos >= len(hs) {
			break
		}
		end := min(pos+sz, len(hs))
		chunk := hs[pos:end]
		out = append(out, 0x16, 0x03, 0x01)
		out = binary.BigEndian.AppendUint16(out, uint16(len(chunk)))
		out = append(out, chunk...)
		pos = end
	}
	if pos < len(hs) {
		chunk := hs[pos:]
		out = append(out, 0x16, 0x03, 0x01)
		out = binary.BigEndian.AppendUint16(out, uint16(len(chunk)))
		out = append(out, chunk...)
	}
	return out
}

func splitChunks(data []byte, chunkSize int) [][]byte {
	var chunks [][]byte
	for len(data) > 0 {
		n := min(chunkSize, len(data))
		chunks = append(chunks, data[:n])
		data = data[n:]
	}
	return chunks
}

func TestSnifferFragmentedPostQuantumTLS(t *testing.T) {
	ctx := context.WithValue(context.Background(), core.XrayKey(1), new(core.Instance))
	hs := buildTestTLSClientHello("pq-segments.example.com", 3400)

	tests := []struct {
		name   string
		wire   []byte
		chunks [][]byte
	}{
		{
			name:   "single-record ClientHello in 4 TCP segments",
			wire:   frameTestTLSRecords(hs),
			chunks: splitChunks(frameTestTLSRecords(hs), 1000),
		},
		{
			name:   "multi-record ClientHello in 4 TCP segments",
			wire:   frameTestTLSRecords(hs, 1100, 1100),
			chunks: splitChunks(frameTestTLSRecords(hs, 1100, 1100), 1000),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if len(tt.chunks) < 3 {
				t.Fatalf("expected >= 3 chunks, got %d", len(tt.chunks))
			}
			tr := &chunkedTimeoutReader{chunks: tt.chunks}
			cReader := &cachedReader{reader: tr}
			defer cReader.Interrupt()

			res, err := sniffer(ctx, cReader, false, net.Network_TCP)
			if err != nil {
				t.Fatalf("sniffer failed: %v", err)
			}
			if res.Protocol() != "tls" || res.Domain() != "pq-segments.example.com" {
				t.Fatalf("got protocol=%q domain=%q, want tls / pq-segments.example.com", res.Protocol(), res.Domain())
			}

			// Verify all sniffed bytes remain intact in cachedReader for downstream forwarding.
			mb, err := cReader.ReadMultiBuffer()
			if err != nil {
				t.Fatalf("ReadMultiBuffer failed: %v", err)
			}
			defer buf.ReleaseMulti(mb)
			got := make([]byte, mb.Len())
			mb.Copy(got)
			if !bytes.Equal(got, tt.wire) {
				t.Fatalf("cached bytes mismatch: got %d bytes, want %d bytes", len(got), len(tt.wire))
			}
		})
	}
}

func TestSnifferStopsWhenPayloadBufferIsFull(t *testing.T) {
	ctx := context.WithValue(context.Background(), core.XrayKey(1), new(core.Instance))
	// Build a valid multi-record ClientHello whose handshake length is within maxClientHelloLen (32767),
	// but whose framed TLS records exceed the 32 KiB dispatcher payload buffer due to record headers.
	hs := buildTestTLSClientHello("oversize.example.com", 32600)
	// Split into 200-byte records: ~164 records * 5 bytes header = +820 bytes -> wire size > 32768.
	splits := make([]int, len(hs)/200)
	for i := range splits {
		splits[i] = 200
	}
	framed := frameTestTLSRecords(hs, splits...)
	if len(framed) <= 32768 {
		t.Fatalf("expected framed size > 32768, got %d", len(framed))
	}

	// Provide extra chunks beyond 32768 bytes to verify the sniffer stops once payload is full.
	chunks := splitChunks(framed, 4096)
	for range 10 {
		chunks = append(chunks, make([]byte, 4096))
	}

	tr := &chunkedTimeoutReader{chunks: chunks}
	cReader := &cachedReader{reader: tr}
	defer cReader.Interrupt()

	_, err := sniffer(ctx, cReader, false, net.Network_TCP)
	if err != errSniffingTimeout {
		t.Fatalf("err = %v, want errSniffingTimeout", err)
	}
	// 32768 / 4096 = 8 reads fills the payload buffer; sniffer must stop immediately on the 8th read.
	if tr.reads != 8 {
		t.Fatalf("reads = %d, want 8 (should stop as soon as payload buffer is full)", tr.reads)
	}
}
