package mux

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/udpdiag"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestXUDPReusesDetachedLink(t *testing.T) {
	id := [8]byte{4, 3, 2, 1}
	before := XUDPEvents()
	input, source := pipe.New()
	sink, output := pipe.New()
	defer source.Close()
	defer sink.Interrupt()
	x := &XUDP{
		GlobalID: id, Status: Expiring, Expire: time.Now().Add(time.Minute),
		Mux: &Session{input: input, output: output, parent: NewSessionManager(), closed: true},
	}
	XUDPManager.Lock()
	XUDPManager.Map[id] = x
	XUDPManager.Unlock()
	defer func() { XUDPManager.Lock(); delete(XUDPManager.Map, id); XUDPManager.Unlock() }()
	w := &ServerWorker{link: &transport.Link{Writer: buf.Discard}, sessionManager: NewSessionManager()}
	meta := &FrameMetadata{GlobalID: id, Target: net.UDPDestination(net.LocalHostIP, 3478), SessionID: 1}
	reader := &buf.BufferedReader{Buffer: buf.MultiBuffer{buf.FromBytes([]byte{0, 1, 42})}}
	if err := w.handleStatusNew(context.Background(), meta, reader); err != nil {
		t.Fatal(err)
	}
	mb, err := sink.ReadMultiBufferTimeout(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(mb)
	if mb.String() != "*" {
		t.Fatal("first packet lost")
	}
	after := XUDPEvents()
	if after["reused"] != before["reused"]+1 || after["dispatched"] != before["dispatched"] {
		t.Fatal(after)
	}
}

func TestClosedHandoff(t *testing.T) {
	x := &XUDP{initial3478: true, trace: new(udpdiag.Trace)}
	x.trace.End(context.Canceled, true, false)
	before := XUDPHandoffs()
	x.observeHandoff("peer_end", io.ErrClosedPipe)
	after := XUDPHandoffs()
	for k, v := range map[string]string{"activity": "unseen", "relay": "timer", "detach": "peer_end"} {
		key := Handoff{"3478", "closed_pipe", k, v}
		if after[key] != before[key]+1 {
			t.Fatal(key)
		}
	}
}
