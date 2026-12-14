package multiplex_test

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// xudpServer starts a server worker for a connection of user and reports the
// user of every flow it dispatches.
func xudpServer(t *testing.T, user *protocol.MemoryUser, dispatched chan string) *buf.Link {
	t.Helper()
	serverLink, peerLink := newLinkPair()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Source: net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 9}), 40000),
		User:   user,
	})
	worker := multiplex.NewServerWorker(ctx, func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		dispatched <- session.InboundFromContext(ctx).User.Email
		go func() {
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				buf.ReleaseMulti(mb)
				if err != nil {
					return
				}
			}
		}()
		return nil
	}, serverLink)
	t.Cleanup(func() {
		common.Close(peerLink.Writer)
		worker.Close()
	})
	return peerLink
}

// xudpRequest is the frame that opens an XUDP session with globalID.
func xudpRequest(globalID [8]byte, payload string) buf.MultiBuffer {
	target := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 53}), 53)
	frame := buf.New()
	frame.UDP = &target
	common.Must((multiplex.FrameMetadata{
		SessionID: 1, SessionStatus: multiplex.SessionStatusNew, Target: target,
		Option: multiplex.OptionData, GlobalID: globalID,
	}).WriteTo(frame))
	common.Must2(frame.Write(binary.BigEndian.AppendUint16(nil, uint16(len(payload)))))
	return buf.MultiBuffer{frame, buf.FromBytes([]byte(payload))}
}

func receiveDispatch(t *testing.T, dispatched chan string) string {
	t.Helper()
	select {
	case email := <-dispatched:
		return email
	case <-time.After(2 * time.Second):
		return ""
	}
}

func TestXUDPFlowBelongsToItsUser(t *testing.T) {
	alice := &protocol.MemoryUser{Email: "alice"}
	bob := &protocol.MemoryUser{Email: "bob"}
	globalID := [8]byte{0x5a, 1, 2, 3, 4, 5, 6, 7}
	dispatched := make(chan string, 4)

	common.Must(xudpServer(t, alice, dispatched).Writer.WriteMultiBuffer(xudpRequest(globalID, "a")))
	if email := receiveDispatch(t, dispatched); email != "alice" {
		t.Fatalf("first flow dispatched for %q, want alice", email)
	}

	// Another user with the same global ID gets a flow of its own.
	common.Must(xudpServer(t, bob, dispatched).Writer.WriteMultiBuffer(xudpRequest(globalID, "b")))
	if email := receiveDispatch(t, dispatched); email != "bob" {
		t.Fatalf("bob's request dispatched for %q, want a flow of bob's own", email)
	}

	// The same user with the same global ID rebinds its flow.
	common.Must(xudpServer(t, alice, dispatched).Writer.WriteMultiBuffer(xudpRequest(globalID, "c")))
	select {
	case email := <-dispatched:
		t.Fatalf("alice's reconnection dispatched a new flow for %q, want a rebind", email)
	case <-time.After(500 * time.Millisecond):
	}
}
