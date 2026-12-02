package proxy

import (
	"bytes"
	"context"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

type collectWriter struct {
	data []byte
}

func (w *collectWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for _, b := range mb {
		w.data = append(w.data, b.Bytes()...)
	}
	buf.ReleaseMulti(mb)
	return nil
}

// Transports such as gRPC (Hunk) hand over a received chunk as a single Buffer
// created with buf.NewExisted, so its length may exceed buf.Size.
func payload(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i)
	}
	return data
}

func oversizeBuffer(n int) *buf.Buffer {
	return buf.NewExisted(payload(n))
}

func TestReshapeMultiBufferOversizeBuffer(t *testing.T) {
	for _, n := range []int{buf.Size + 1, 2*buf.Size - 20, 2 * buf.Size, 16384, 65536} {
		mb := ReshapeMultiBuffer(context.Background(), buf.MultiBuffer{oversizeBuffer(n)})
		total := 0
		for _, b := range mb {
			if b.Len() >= buf.Size-21 {
				t.Fatalf("size %d: reshaped buffer of %d bytes leaves no room for padding", n, b.Len())
			}
			total += int(b.Len())
		}
		if total != n {
			t.Fatalf("size %d: reshape lost data, got %d bytes", n, total)
		}
		buf.ReleaseMulti(mb)
	}
}

func TestVisionWriterOversizeBufferNoPanic(t *testing.T) {
	for _, n := range []int{16384, 24576, 65536} {
		state := NewTrafficState(make([]byte, 16))
		out := &collectWriter{}
		w := NewVisionWriter(out, state, true, context.Background(), nil, nil, nil)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("size %d: VisionWriter panicked: %v", n, r)
				}
			}()
			if err := w.WriteMultiBuffer(buf.MultiBuffer{oversizeBuffer(n)}); err != nil {
				t.Fatalf("size %d: write failed: %v", n, err)
			}
		}()
		if !bytes.Contains(out.data, payload(64)) {
			t.Fatalf("size %d: payload not found in padded output", n)
		}
	}
}
