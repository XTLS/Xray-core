package splithttp

import (
	"bytes"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestPacketWriterPacksSmallWrites(t *testing.T) {
	budget := uploadBudget{bytes: 2 * buf.Size}
	q := budget.newQueue(buf.Size + 1)
	defer q.Interrupt()
	for i := 0; i < buf.Size+1; i++ {
		if n, err := q.Write([]byte{byte(i)}); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	q.Close()
	data, _ := q.ReadMultiBuffer()
	defer buf.ReleaseMulti(data)
	if len(data) != 2 || data.Len() != buf.Size+1 {
		t.Fatal(len(data), data.Len())
	}
	if data, err := q.ReadMultiBuffer(); data != nil || err != io.EOF {
		t.Fatal("expected drained queue")
	}
	if _, err := q.Write([]byte{1}); err != io.ErrClosedPipe {
		t.Fatal(err)
	}
}

func TestPacketWriterSplit(t *testing.T) {
	for _, limit := range []int32{3, buf.Size - 1, buf.Size + 1, 1000000} {
		budget := uploadBudget{bytes: buf.Size}
		q := budget.newQueue(limit)
		defer q.Interrupt()
		src := bytes.Repeat([]byte("packet"), 5000)
		done := make(chan error, 1)
		go func() {
			n, err := q.Write(src)
			if n != len(src) && err == nil {
				err = io.ErrShortWrite
			}
			q.Close()
			done <- err
		}()
		var got bytes.Buffer
		for data, _ := q.ReadMultiBuffer(); data != nil; data, _ = q.ReadMultiBuffer() {
			if data.Len() > limit {
				t.Fatal("oversize POST", data.Len(), limit)
			}
			for _, b := range data {
				got.Write(b.Bytes())
			}
			buf.ReleaseMulti(data)
		}
		if err := <-done; err != nil || !bytes.Equal(got.Bytes(), src) {
			t.Fatal(limit, err, got.Len())
		}
	}
}

func TestPacketWriterInterrupt(t *testing.T) {
	budget := uploadBudget{bytes: 2 * buf.Size}
	q := budget.newQueue(buf.Size)
	done := make(chan error, 1)
	go func() {
		_, err := q.Write(make([]byte, 4*buf.Size))
		done <- err
	}()
	data, _ := q.ReadMultiBuffer()
	buf.ReleaseMulti(data)
	q.Interrupt()
	q.Interrupt()
	if err := <-done; err != io.ErrClosedPipe {
		t.Fatal(err)
	}
	if data, err := q.ReadMultiBuffer(); data != nil || err != io.EOF {
		t.Fatal("data after interrupt")
	}
}

func TestPacketWriterSharedBudget(t *testing.T) {
	b := uploadBudget{bytes: 2 * buf.Size}
	a, c := b.newQueue(1000000), b.newQueue(1000000)
	defer a.Interrupt()
	defer c.Interrupt()
	if _, err := a.Write(make([]byte, 3*buf.Size)); err != nil {
		t.Fatal(err)
	}
	// Even with the shared budget exhausted a second stream can progress.
	done := make(chan error, 1)
	go func() { _, err := c.Write(make([]byte, 2*buf.Size)); done <- err }()
	data, err := c.ReadMultiBuffer()
	if err != nil || len(data) != 1 || b.used.Load() != 2 {
		t.Fatal(len(data), err, b.used.Load())
	}
	buf.ReleaseMulti(data)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	a.Interrupt()
	if b.used.Load() != 0 {
		t.Fatal("leaked shared buffers")
	}
	if _, err := c.Write(make([]byte, 2*buf.Size)); err != nil {
		t.Fatal(err)
	}
	c.Close()
	data, err = c.ReadMultiBuffer()
	if err != nil || len(data) != 3 || b.used.Load() != 2 {
		t.Fatal(len(data), err, b.used.Load())
	}
	buf.ReleaseMulti(data)
	if _, err := c.ReadMultiBuffer(); err != io.EOF || b.used.Load() != 0 {
		t.Fatal(err, b.used.Load())
	}
}

func TestPacketWriterInterruptDuringSend(t *testing.T) {
	b := uploadBudget{bytes: 4 * buf.Size}
	q := b.newQueue(3 * buf.Size)
	data := make([]byte, 3*buf.Size)
	if _, err := q.Write(data); err != nil {
		t.Fatal(err)
	}
	packet, err := q.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(packet)
	if _, err := q.Write(data); err != nil {
		t.Fatal(err)
	}
	if b.used.Load() != 4 {
		t.Fatal("outgoing batch was not charged")
	}
	q.Interrupt()
	q.Interrupt()
	if b.used.Load() != 0 || packet.Len() != 3*buf.Size {
		t.Fatal("incorrect ownership after interrupt")
	}
}
