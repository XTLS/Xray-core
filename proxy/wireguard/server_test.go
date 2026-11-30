package wireguard

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type closeCountingTUN struct {
	tun.Device
	closes      atomic.Int32
	readStopped chan struct{}
}

func (t *closeCountingTUN) Close() error {
	t.closes.Add(1)
	return t.Device.Close()
}

func (t *closeCountingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	if err != nil {
		close(t.readStopped)
	}
	return n, err
}

func TestServerStartClosesOnFailure(t *testing.T) {
	listenErr := errors.New("test listener failed")
	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "IpcSet", key: "invalid"},
		{name: "Up", key: strings.Repeat("01", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mask := finalmask.NewFinalMask(nil, nil, nil, nil, nil, func(context.Context, net.Addr) (net.PacketConn, error) {
				return nil, listenErr
			})
			s := &Server{
				conf:           &DeviceConfig{SecretKey: tc.key},
				src:            net.UDPDestination(net.LocalHostIP, 0),
				streamSettings: &internet.MemoryStreamConfig{FinalMask: mask},
				users:          &sync.Map{},
			}
			tunDevice, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1420, s)
			if err != nil {
				t.Fatal(err)
			}
			// Consume the initial EventUp so only the explicit Up can open the bind.
			<-tunDevice.Events()
			trackedTUN := &closeCountingTUN{Device: tunDevice, readStopped: make(chan struct{})}
			t.Cleanup(func() {
				if trackedTUN.closes.Load() == 0 {
					tunDevice.Close()
				}
			})
			s.tun = trackedTUN

			err = s.Start()
			if tc.name == "IpcSet" {
				if ipcErr, ok := err.(*device.IPCError); !ok || !strings.Contains(ipcErr.Error(), "failed to set private_key") {
					t.Fatalf("Start error = %v, want the original IPC private key error", err)
				}
			} else if err != listenErr {
				t.Fatalf("Start error = %v, want the original bind error %v", err, listenErr)
			}
			select {
			case <-trackedTUN.readStopped:
			default:
				t.Fatal("Start returned before the device stopped reading the TUN")
			}
			if s.dev != nil || s.tun != nil {
				t.Fatal("server retained a device or TUN after startup failed")
			}
			if err := s.Start(); err == nil || !strings.HasSuffix(err.Error(), "wireguard inbound TUN is closed") {
				t.Fatalf("second Start error = %v, want a closed TUN error", err)
			}
			for range 2 {
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if closes := trackedTUN.closes.Load(); closes != 1 {
				t.Fatalf("TUN closed %d times, want 1", closes)
			}
		})
	}
}

func TestServerStartKeepsDeviceUntilClose(t *testing.T) {
	s := &Server{
		conf:           &DeviceConfig{SecretKey: strings.Repeat("01", 32)},
		src:            net.UDPDestination(net.ParseAddress("127.0.0.1"), 0),
		streamSettings: &internet.MemoryStreamConfig{},
		users:          &sync.Map{},
	}
	tunDevice, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, 1420, s)
	if err != nil {
		t.Fatal(err)
	}
	s.tun = tunDevice
	t.Cleanup(func() { s.Close() })
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	dev := s.dev
	if dev == nil {
		t.Fatal("Start did not retain the device")
	}
	select {
	case <-dev.Wait():
		t.Fatal("Start closed the device on success")
	default:
	}
	if err := s.Start(); err != nil || s.dev != dev {
		t.Fatalf("second Start did not reuse the running device, error = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dev.Wait():
	default:
		t.Fatal("Close did not close the device")
	}
}

// stackConn is a TCP connection as the stack hands it over: it is its own buf.Writer.
type stackConn struct {
	net.Conn
	closed atomic.Int32
}

func (c *stackConn) Read([]byte) (int, error) { return 0, io.EOF }

func (c *stackConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func (c *stackConn) Close() error {
	c.closed.Add(1)
	return nil
}

func (c *stackConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IP{10, 0, 0, 2}, Port: 1234}
}

// closingDispatcher does what an outbound does when the other side has no more to send.
type closingDispatcher struct {
	routing.Dispatcher
	conn   *stackConn
	closed int32
}

func (d *closingDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	common.Close(link.Writer)
	d.closed = d.conn.closed.Load()
	return nil
}

func TestServerKeepsConnectionOpenWhenWriterCloses(t *testing.T) {
	conn := &stackConn{}
	dispatcher := &closingDispatcher{conn: conn}
	users := &sync.Map{}
	users.Store([32]byte{1}, &protocol.MemoryUser{
		Email:   "love@xray.com",
		Account: &MemoryAccount{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}},
	})
	s := &Server{ctx: context.Background(), dispatcher: dispatcher, users: users}
	s.HandleConnection(conn, net.TCPDestination(net.ParseAddress("192.0.2.1"), 443))

	if dispatcher.closed != 0 {
		t.Fatal("the connection was closed with its writer, while the peer may still be sending")
	}
	if got := conn.closed.Load(); got != 1 {
		t.Fatalf("connection closed %d times, want 1", got)
	}
}
