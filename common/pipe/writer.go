package pipe

import (
	"github.com/xtls/xray-core/common/buf"
)

// Writer is a buf.Writer that writes data into a pipe.
type Writer struct {
	pipe *pipe
}

// WriteMultiBuffer implements buf.Writer.
func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.pipe.WriteMultiBuffer(mb)
}

// Close implements io.Closer. After the pipe is closed, writing to the pipe will return io.ErrClosedPipe, while reading will return io.EOF.
func (w *Writer) Close() error {
	return w.pipe.Close()
}

func (w *Writer) Len() int32 {
	return w.pipe.Len()
}

// Interrupt implements common.Interruptible.
func (w *Writer) Interrupt() {
	w.pipe.Interrupt()
}

// SetPacketWindow applies an additional packet limit only to blocking
// pipes. Releasing it must wake a writer already asleep on the lower limit.
// The configured byte limit and discard behavior never change.
func (w *Writer) SetPacketWindow(n int) {
	p := w.pipe
	p.Lock()
	wake := false
	if !p.option.discardOverflow && n >= 0 {
		wake = p.packetWindow > 0 && (n == 0 || n > p.packetWindow)
		p.packetWindow = n
	}
	p.Unlock()
	if wake {
		p.writeSignal.Signal()
	}
}
