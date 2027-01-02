package xicmp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xicmp"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func TestICMPEchoMarshal(t *testing.T) {
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   65535,
			Seq:  65537,
			Data: nil,
		},
	}
	ICMPTypeEcho, _ := msg.Marshal(nil)
	fmt.Println("ICMPTypeEcho", len(ICMPTypeEcho), ICMPTypeEcho)

	msg = icmp.Message{
		Type: ipv4.ICMPTypeEchoReply,
		Code: 0,
		Body: &icmp.Echo{
			ID:   65535,
			Seq:  65537,
			Data: nil,
		},
	}
	ICMPTypeEchoReply, _ := msg.Marshal(nil)
	fmt.Println("ICMPTypeEchoReply", len(ICMPTypeEchoReply), ICMPTypeEchoReply)

	msg = icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Code: 0,
		Body: &icmp.Echo{
			ID:   65535,
			Seq:  65537,
			Data: nil,
		},
	}
	ICMPTypeEchoRequest, _ := msg.Marshal(nil)
	fmt.Println("ICMPTypeEchoRequest", len(ICMPTypeEchoRequest), ICMPTypeEchoRequest)

	msg = icmp.Message{
		Type: ipv6.ICMPTypeEchoReply,
		Code: 0,
		Body: &icmp.Echo{
			ID:   65535,
			Seq:  65537,
			Data: nil,
		},
	}
	V6ICMPTypeEchoReply, _ := msg.Marshal(nil)
	fmt.Println("V6ICMPTypeEchoReply", len(V6ICMPTypeEchoReply), V6ICMPTypeEchoReply)

	if !bytes.Equal(ICMPTypeEcho[0:2], []byte{8, 0}) || !bytes.Equal(ICMPTypeEcho[4:], []byte{255, 255, 0, 1}) {
		t.Fatalf("ICMPTypeEcho Type/Code or ID/Seq mismatch: %v", ICMPTypeEcho)
	}
	if !bytes.Equal(ICMPTypeEchoReply[0:2], []byte{0, 0}) || !bytes.Equal(ICMPTypeEchoReply[4:], []byte{255, 255, 0, 1}) {
		t.Fatalf("ICMPTypeEchoReply Type/Code or ID/Seq mismatch: %v", ICMPTypeEchoReply)
	}
	if !bytes.Equal(ICMPTypeEchoRequest[0:2], []byte{128, 0}) || !bytes.Equal(ICMPTypeEchoRequest[4:], []byte{255, 255, 0, 1}) {
		t.Fatalf("ICMPTypeEchoRequest Type/Code or ID/Seq mismatch: %v", ICMPTypeEchoRequest)
	}
	if !bytes.Equal(V6ICMPTypeEchoReply[0:2], []byte{129, 0}) || !bytes.Equal(V6ICMPTypeEchoReply[4:], []byte{255, 255, 0, 1}) {
		t.Fatalf("V6ICMPTypeEchoReply Type/Code or ID/Seq mismatch: %v", V6ICMPTypeEchoReply)
	}
}

func TestWrapPacketConnClientDomainResolution(t *testing.T) {
	ownerCtx, cancelOwner := context.WithCancel(t.Context())
	cancelOwner()
	expiredCtx, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()
	resolveErr, domain := errors.New("resolve failed"), net.DomainAddress("example.com")
	for _, tc := range []struct {
		name, resIP     string
		ips             []string
		ctx             context.Context
		addr            net.Address
		noResolve       bool
		resErr, wantErr error
		wantCalls       int
	}{
		{name: "ipv4", addr: domain, resIP: "198.51.100.10", wantCalls: 1, wantErr: context.Canceled},
		{name: "ipv6", addr: domain, resIP: "2001:db8::10", wantCalls: 1, wantErr: context.Canceled},
		{name: "resolve-err", addr: domain, resErr: resolveErr, wantCalls: 1, wantErr: resolveErr},
		{name: "nil-ip", addr: domain, wantCalls: 1},
		{name: "static-ips", ips: []string{"198.51.100.1"}, addr: domain, resIP: "198.51.100.10", wantErr: context.Canceled},
		{name: "ip-dest", addr: net.IPAddress(net.ParseIP("198.51.100.20")), resIP: "198.51.100.10", wantErr: context.Canceled},
		{name: "nil-dest"},
		{name: "nil-resolver", ctx: expiredCtx, addr: domain, noResolve: true, wantErr: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := tc.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			var dest *net.Destination
			if tc.addr != nil {
				d := net.UDPDestination(tc.addr, 443)
				dest = &d
			}
			calls, dialer := 0, &internet.MaskDialer{OwnerCtx: ownerCtx}
			if !tc.noResolve {
				dialer.ResolveIP = func(context.Context, net.Destination) (net.IP, error) {
					calls++
					return net.ParseIP(tc.resIP), tc.resErr
				}
			}
			_, err := (&xicmp.Config{IPs: tc.ips}).WrapPacketConnClient(ctx, nil, dest, dialer)
			if calls != tc.wantCalls || (dest != nil && dest.Address != tc.addr) {
				t.Fatalf("calls=%d (want %d), dest=%v", calls, tc.wantCalls, dest)
			}
			if (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) || (tc.wantErr == nil && (err == nil || err.Error() != "empty ip addresses")) {
				t.Fatalf("error: got=%v want=%v", err, tc.wantErr)
			}
		})
	}
}
