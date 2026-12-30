package grpc

import (
	"bufio"
	"bytes"
	"testing"
	"testing/iotest"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/pipe"
)

func TestMessages(t *testing.T) {
	want := bytes.Repeat([]byte("0123456789"), 5000)
	pipeReader, pipeWriter := pipe.New()
	if err := (&writer{pipeWriter}).WriteMultiBuffer(buf.MergeBytes(nil, want)); err != nil {
		t.Fatal(err)
	}
	pipeWriter.Close()
	stream := iotest.OneByteReader(&buf.BufferedReader{Reader: pipeReader})
	got, err := buf.ReadAllToBytes(&buf.BufferedReader{Reader: &reader{Reader: bufio.NewReader(stream)}})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%d bytes of %d, %v", len(got), len(want), err)
	}
}
