package outbound

import (
	goerrors "errors"
	"io"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/vless/encryption"
)

// More than a TLS or HTTP/2 client sends before it hears from the target.
const maxReplaySize = 64 * 1024

// replayReader keeps a copy of a 0-RTT request until the server answers, to send it again if the ticket is refused.
type replayReader struct {
	buf.Reader
	kept    buf.MultiBuffer
	keeping bool
	err     error
	pending chan readResult // the read in flight, which can outlive the first attempt
	answer  chan error      // result of reading the server's response header
	verdict chan bool       // whether the request can be sent again
}

type readResult struct {
	mb  buf.MultiBuffer
	err error
}

func newReplayReader(reader buf.Reader) *replayReader {
	return &replayReader{Reader: reader, keeping: true, answer: make(chan error, 1), verdict: make(chan bool, 1)}
}

func (r *replayReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if !r.keeping && r.kept == nil && r.err == nil && r.pending == nil {
		return r.Reader.ReadMultiBuffer()
	}
	return r.read(nil)
}

func (r *replayReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	return r.read(time.After(timeout))
}

func (r *replayReader) read(timeout <-chan time.Time) (buf.MultiBuffer, error) {
	if !r.keeping && r.kept != nil {
		mb := r.kept
		r.kept = nil
		return mb, nil
	}
	if r.err != nil {
		return nil, r.err
	}
	if r.pending == nil {
		pending := make(chan readResult, 1)
		r.pending = pending
		go func() {
			mb, err := r.Reader.ReadMultiBuffer()
			pending <- readResult{mb, err}
		}()
	}
	for {
		select {
		case result := <-r.pending:
			r.pending = nil
			r.err = result.err
			r.keep(result)
			return result.mb, result.err
		case err := <-r.answer:
			if goerrors.Is(err, encryption.ErrNewHandshakeNeeded) {
				r.answer <- err // for finish
				return nil, err
			}
			r.drop()
		case <-timeout:
			return nil, buf.ErrReadTimeout
		}
	}
}

func (r *replayReader) keep(result readResult) {
	if !r.keeping {
		return
	}
	if r.kept.Len()+result.mb.Len() > maxReplaySize || result.err != nil && errors.Cause(result.err) != io.EOF {
		r.drop()
		return
	}
	for _, b := range result.mb {
		if !b.IsEmpty() { // nil at EOF
			r.kept = buf.MergeBytes(r.kept, b.Bytes())
		}
	}
}

func (r *replayReader) drop() {
	if r.keeping {
		r.keeping = false
		buf.ReleaseMulti(r.kept)
		r.kept = nil
		r.verdict <- false
	}
}

// finish ends the first attempt's upload. Even a failed one waits for the answer, which tells whether to retry.
func (r *replayReader) finish(err error) error {
	if r.keeping {
		if answer := <-r.answer; goerrors.Is(answer, encryption.ErrNewHandshakeNeeded) {
			r.verdict <- true
			return answer
		}
		r.drop()
	}
	return err
}

// rewind makes the reader start over with the kept copy, if there still is one.
func (r *replayReader) rewind() bool {
	if !<-r.verdict {
		return false
	}
	r.keeping = false
	return true
}
