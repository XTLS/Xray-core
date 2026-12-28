package kcp_test

import (
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	. "github.com/xtls/xray-core/transport/internet/kcp"
)

type NoOpCloser int

func (NoOpCloser) Close() error {
	return nil
}

func TestConnectionReadTimeout(t *testing.T) {
	conn := NewConnection(ConnMetadata{Conversation: 1}, buf.DiscardBytes, NoOpCloser(0), &Config{
		Mtu:              1350,
		Tti:              50,
		UplinkCapacity:   5,
		DownlinkCapacity: 20,
		CwndMultiplier:   20,
		MaxSendingWindow: 2 * 1024 * 1024,
	})
	conn.SetReadDeadline(time.Now().Add(time.Second))

	b := make([]byte, 1024)
	nBytes, err := conn.Read(b)
	if nBytes != 0 || err == nil {
		t.Error("unexpected read: ", nBytes, err)
	}

	conn.Terminate()
}

func TestConnectionEmptySegment(t *testing.T) {
	conn := NewConnection(ConnMetadata{Conversation: 1}, buf.DiscardBytes, NoOpCloser(0), NewConfig().(*Config))
	defer conn.Terminate()

	var segments []Segment
	for i, payload := range []string{"abc", "", "d"} {
		seg := &DataSegment{Conv: 1, Number: uint32(i)}
		seg.Data().WriteString(payload)
		segments = append(segments, seg)
	}
	conn.Input(segments)

	mb, err := conn.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if s := buf.Compact(mb).String(); s != "abcd" {
		t.Error("unexpected payload: ", s)
	}
}

type noOpLog struct{}

func (noOpLog) Handle(log.Message) {}

// The peer says it is closing, and its CommandTerminate never arrives.
func TestConnectionPeerClosedTimeout(t *testing.T) {
	log.RegisterHandler(noOpLog{}) // the default one's goroutine would hold the fake clock still
	synctest.Test(t, func(t *testing.T) {
		conn := NewConnection(ConnMetadata{Conversation: 1}, buf.DiscardBytes, NoOpCloser(0), NewConfig().(*Config))
		conn.Input([]Segment{&CmdOnlySegment{Conv: 1, Cmd: CommandPing, Option: SegmentOptionClose}})

		var readErr error
		go func() {
			_, readErr = conn.Read(make([]byte, 1))
		}()

		time.Sleep(time.Minute)
		synctest.Wait()
		if readErr != io.EOF {
			t.Error("unexpected read error: ", readErr)
		}
		if state := conn.State(); state != StateTerminated {
			t.Error("unexpected state: ", state)
		}

		conn.Close() // so that a failure ends the reader too
		time.Sleep(time.Minute)
	})
}

func TestConnectionInterface(t *testing.T) {
	_ = io.Writer(new(Connection))
	_ = io.Reader(new(Connection))
	_ = buf.Reader(new(Connection))
	_ = buf.Writer(new(Connection))
}
