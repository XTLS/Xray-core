package grpc

import (
	"bufio"
	"encoding/binary"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/pipe"
)

// A gRPC message is a byte for compression, 4 bytes of length and one of these in protobuf:
//
//	message Hunk { bytes data = 1; }
//	message MultiHunk { repeated bytes data = 1; }
const dataTag = 1<<3 | 2

type writer struct {
	*pipe.Writer
}

func (w *writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	out := make(buf.MultiBuffer, 0, 2*len(mb))
	for _, b := range mb {
		header := binary.AppendUvarint([]byte{0, 0, 0, 0, 0, dataTag}, uint64(b.Len()))
		binary.BigEndian.PutUint32(header[1:], uint32(len(header)-5)+uint32(b.Len()))
		out = append(out, buf.FromBytes(header), b)
	}
	return w.Writer.WriteMultiBuffer(out)
}

type reader struct {
	*bufio.Reader
	left uint64 // of the current data
}

func (r *reader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for r.left == 0 {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		switch b {
		case 0: // the next message, its length is not needed
			_, err = r.Discard(4)
		case dataTag:
			r.left, err = binary.ReadUvarint(r)
		default:
			err = errors.New("unexpected byte ", b, " in gRPC stream")
		}
		if err != nil {
			return nil, err
		}
	}
	b := buf.New()
	n, err := b.ReadFullFrom(r.Reader, int32(min(r.left, buf.Size)))
	if err != nil {
		b.Release()
		return nil, err
	}
	r.left -= uint64(n)
	return buf.MultiBuffer{b}, nil
}
