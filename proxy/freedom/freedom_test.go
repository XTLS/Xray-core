package freedom

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestUnconditionalBlockFastPath(t *testing.T) {
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		t.Run(network.String(), func(t *testing.T) {
			const reply = "blocked"
			h := new(Handler)
			if err := h.Init(&Config{Firewall: []*FirewallConfig{{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  &Reply{Type: "custom", CustomResponseData: []byte(reply)},
			}}}, nil); err != nil {
				t.Fatal(err)
			}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: net.Destination{Network: network, Address: net.DomainAddress("blocked.invalid"), Port: 443},
			}})
			var output bytes.Buffer
			link := &buf.Link{
				Reader: buf.NewReader(bytes.NewReader(nil)),
				Writer: &buf.BufferToBytesWriter{Writer: &output},
			}
			// An unconditional block must finish without touching the dialer or resolving the domain.
			if err := h.Process(ctx, link); err != nil {
				t.Fatal(err)
			}
			if output.String() != reply {
				t.Fatalf("reply = %q, want %q", output.String(), reply)
			}
		})
	}
}

func TestFirewallReply(t *testing.T) {
	custom := bytes.Repeat([]byte("custom response"), buf.Size)
	for _, test := range []struct {
		name  string
		reply *Reply
		want  []byte
	}{
		{name: "default"},
		{name: "none", reply: &Reply{Type: "none"}},
		{name: "http", reply: &Reply{Type: "http"}},
		{name: "custom", reply: &Reply{Type: "custom", CustomResponseData: custom}, want: custom},
	} {
		t.Run(test.name, func(t *testing.T) {
			rule, err := buildRule(&FirewallConfig{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  test.reply,
			})
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			dest := net.TCPDestination(net.LocalHostIP, 80)
			if err := new(Handler).blackhole(context.Background(), buf.NewReader(bytes.NewReader(nil)), &buf.BufferToBytesWriter{Writer: &output}, rule, &dest); err != nil {
				t.Fatal(err)
			}
			if test.name == "http" {
				response, err := http.ReadResponse(bufio.NewReader(&output), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusForbidden {
					t.Fatalf("HTTP status = %d, want 403", response.StatusCode)
				}
			} else if !bytes.Equal(output.Bytes(), test.want) {
				t.Fatalf("reply has %d bytes, want %d", output.Len(), len(test.want))
			}
		})
	}
}

func TestTCPRequestEOFAllowsResponse(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IP{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	const request, response = "request", "response"
	done := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			done <- err
			return
		}
		// The origin cannot reply until it sees the end of the request.
		b, err := io.ReadAll(conn)
		if err == nil && string(b) == request {
			_, err = io.WriteString(conn, response)
		}
		done <- err
	}()

	dialer, err := internet.DialerFromFunc(func(ctx context.Context, dest net.Destination, _ *internet.MemoryStreamConfig) (stat.Connection, error) {
		return net.Dial("tcp", dest.NetAddr())
	})(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{parent: &proxyman.Handler{Transport: dialer}}
	if err := h.Init(&Config{}, new(policy.Instance)); err != nil {
		t.Fatal(err)
	}
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: net.DestinationFromAddr(listener.Addr())}})
	var output bytes.Buffer
	link := &buf.Link{
		Reader: buf.NewReader(bytes.NewBufferString(request)),
		Writer: &buf.BufferToBytesWriter{Writer: &output},
	}
	if err := h.Process(ctx, link); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if output.String() != response {
		t.Fatalf("reply = %q, want %q", output.String(), response)
	}
}
