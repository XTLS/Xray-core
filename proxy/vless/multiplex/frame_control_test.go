package multiplex_test

import (
	"bytes"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

func TestFrameSwitchAndPluxCodec(t *testing.T) {
	globalID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	groupID := [8]byte{8, 7, 6, 5, 4, 3, 2, 1}
	token := [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 1, 2}
	target := net.UDPDestination(net.DomainAddress("dns.example.test"), 5353)

	tests := []struct {
		name string
		in   multiplex.FrameMetadata
	}{
		{
			name: "switch-request",
			in: multiplex.FrameMetadata{
				SessionID: 7, SessionStatus: multiplex.SessionStatusSwitchRequest,
				PendingLimit: 262144,
			},
		},
		{
			name: "switch-ack",
			in: multiplex.FrameMetadata{
				SessionID: 7, SessionStatus: multiplex.SessionStatusSwitchAck,
				Token: token,
			},
		},
		{
			name: "switch-ready",
			in:   multiplex.FrameMetadata{SessionID: 7, SessionStatus: multiplex.SessionStatusSwitchReady},
		},
		{
			name: "switch-cancel",
			in:   multiplex.FrameMetadata{SessionID: 7, SessionStatus: multiplex.SessionStatusSwitchCancel},
		},
		{
			name: "plux",
			in: multiplex.FrameMetadata{
				SessionStatus: multiplex.SessionStatusPlux, Option: multiplex.OptionData,
				Target: target, GlobalID: globalID, GroupID: groupID, PluxSeq: 42,
			},
		},
		{
			name: "plux-close",
			in: multiplex.FrameMetadata{
				SessionStatus: multiplex.SessionStatusPluxClose,
				Target:        target, GlobalID: globalID, GroupID: groupID,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := buf.New()
			defer b.Release()
			if err := tc.in.WriteTo(b); err != nil {
				t.Fatal(err)
			}
			wire := append([]byte(nil), b.Bytes()...)
			var got multiplex.FrameMetadata
			if err := got.Unmarshal(bytes.NewReader(wire), false); err != nil {
				t.Fatal(err)
			}
			if got.SessionID != tc.in.SessionID || got.SessionStatus != tc.in.SessionStatus ||
				got.Option != tc.in.Option || got.Token != tc.in.Token ||
				got.PendingLimit != tc.in.PendingLimit || got.GlobalID != tc.in.GlobalID ||
				got.GroupID != tc.in.GroupID || got.PluxSeq != tc.in.PluxSeq ||
				got.Target != tc.in.Target {
				t.Fatalf("decoded %+v, want %+v", got, tc.in)
			}
		})
	}

	// An older SwitchRequest peer sends only 4 metadata bytes (no PendingLimit).
	old := []byte{0, 4, 0, 7, byte(multiplex.SessionStatusSwitchRequest), 0}
	var decoded multiplex.FrameMetadata
	if err := decoded.Unmarshal(bytes.NewReader(old), false); err != nil {
		t.Fatal(err)
	}
	if decoded.SessionID != 7 || decoded.SessionStatus != multiplex.SessionStatusSwitchRequest || decoded.PendingLimit != 0 {
		t.Fatalf("old switch request decoded as %+v", decoded)
	}

	// A truncated SwitchAck must be rejected instead of accepting a zero token.
	truncated := []byte{0, 8, 0, 7, byte(multiplex.SessionStatusSwitchAck), 0, 1, 2}
	if err := decoded.Unmarshal(bytes.NewReader(truncated), false); err == nil {
		t.Fatal("truncated SwitchAck accepted")
	}
}
