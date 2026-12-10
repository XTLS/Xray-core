package dispatcher_test

import (
	"context"
	"testing"

	. "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type TestCounter int64

func (c *TestCounter) Value() int64 {
	return int64(*c)
}

func (c *TestCounter) Add(v int64) int64 {
	x := int64(*c) + v
	*c = TestCounter(x)
	return x
}

func (c *TestCounter) Set(v int64) int64 {
	*c = TestCounter(v)
	return v
}

func TestStatsWriter(t *testing.T) {
	var c TestCounter
	writer := &SizeStatWriter{
		Counter: &c,
		Writer:  buf.Discard,
	}

	mb := buf.MergeBytes(nil, []byte("abcd"))
	common.Must(writer.WriteMultiBuffer(mb))

	mb = buf.MergeBytes(nil, []byte("efg"))
	common.Must(writer.WriteMultiBuffer(mb))

	if c.Value() != 7 {
		t.Fatal("unexpected counter value. want 7, but got ", c.Value())
	}
}

// Re-dispatching an already-counted link, as loopback does, must not
// count the same bytes a second time.
func TestWrapLinkTrafficCounted(t *testing.T) {
	pm, err := policy.New(context.Background(), &policy.Config{
		Level: map[uint32]*policy.Policy{
			0: {Stats: &policy.Policy_Stats{UserUplink: true, UserDownlink: true}},
		},
	})
	common.Must(err)
	sm, err := stats.NewManager(context.Background(), &stats.Config{})
	common.Must(err)

	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		User:   &protocol.MemoryUser{Email: "user@example.com"},
		Source: net.Destination{Address: net.ParseAddress("1.2.3.4")},
	})

	newLink := func() *transport.Link {
		reader, writer := pipe.New()
		common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("abcd"))))
		return &transport.Link{
			Reader: reader,
			Writer: buf.Discard,
		}
	}
	writeAndRead := func(link *transport.Link) {
		common.Must(link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("efg"))))
		mb, err := link.Reader.ReadMultiBuffer()
		common.Must(err)
		if mb.Len() != 4 {
			t.Fatalf("unexpected read length. want 4, but got %d", mb.Len())
		}
		buf.ReleaseMulti(mb)
	}
	counter := func(name string) int64 {
		if c := sm.GetCounter(name); c != nil {
			return c.Value()
		}
		return 0
	}
	const (
		upName   = "user>>>user@example.com>>>traffic>>>uplink"
		downName = "user>>>user@example.com>>>traffic>>>downlink"
	)

	// First WrapLink counts at inbound entry. Second, flagged WrapLink
	// simulates loopback re-dispatch of the same connection.
	link := newLink()
	link = WrapLink(ctx, pm, sm, link)
	link = WrapLink(session.ContextWithTrafficCounted(ctx, true), pm, sm, link)
	writeAndRead(link)
	if got := counter(downName); got != 3 {
		t.Fatal("unexpected downlink counter. want 3, but got ", got)
	}
	if got := counter(upName); got != 4 {
		t.Fatal("unexpected uplink counter. want 4, but got ", got)
	}

	// A fresh unflagged connection still counts exactly once.
	link = WrapLink(ctx, pm, sm, newLink())
	writeAndRead(link)
	if got := counter(downName); got != 6 {
		t.Fatal("unexpected downlink counter. want 6, but got ", got)
	}
	if got := counter(upName); got != 8 {
		t.Fatal("unexpected uplink counter. want 8, but got ", got)
	}
}
