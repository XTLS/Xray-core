package buf

import "github.com/xtls/xray-core/common"

// SizeStatWriter counts bytes passed to Writer.
type SizeStatWriter struct {
	Counter interface{ Add(int64) int64 }
	Writer  Writer
}

func (w *SizeStatWriter) WriteMultiBuffer(mb MultiBuffer) error {
	w.Counter.Add(int64(mb.Len()))
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *SizeStatWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *SizeStatWriter) Interrupt() {
	common.Interrupt(w.Writer)
}
