package realm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type testRealmRendezvous struct {
	t       *testing.T
	token   string
	realmID string
	srv     *httptest.Server

	mu                   sync.Mutex
	sessions             map[string]bool
	currentSession       string
	currentAddrs         []string
	registerCount        int
	heartbeatCount       int
	connectCount         int
	connectResponseCount int
	deregisterCount      int
	eventsCh             chan PunchEvent
	eventsOpened         chan struct{}
}

func newTestRealmRendezvous(t *testing.T, token, realmID string) *testRealmRendezvous {
	t.Helper()
	r := &testRealmRendezvous{
		t:            t,
		token:        token,
		realmID:      realmID,
		sessions:     make(map[string]bool),
		eventsCh:     make(chan PunchEvent, 8),
		eventsOpened: make(chan struct{}, 8),
	}
	r.srv = httptest.NewServer(r)
	t.Cleanup(r.srv.Close)
	return r
}

func (r *testRealmRendezvous) realmURL() string {
	return "realm+http://" + r.token + "@" + strings.TrimPrefix(r.srv.URL, "http://") + "/" + r.realmID
}

func (r *testRealmRendezvous) bearer(req *http.Request) (string, bool) {
	const prefix = "Bearer "
	h := req.Header.Get("Authorization")
	if !strings.HasPrefix(h, prefix) {
		return "", false
	}
	return strings.TrimPrefix(h, prefix), true
}

func (r *testRealmRendezvous) validSession(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[id]
}

func (r *testRealmRendezvous) invalidateCurrentSession() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.currentSession
	if id != "" {
		r.sessions[id] = false
	}
	return id
}

func (r *testRealmRendezvous) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	prefix := "/v1/" + r.realmID
	if !strings.HasPrefix(req.URL.Path, prefix) {
		http.NotFound(w, req)
		return
	}
	sub := strings.TrimPrefix(req.URL.Path, prefix)
	switch {
	case sub == "" && req.Method == http.MethodPost:
		r.handleRegister(w, req)
	case sub == "" && req.Method == http.MethodDelete:
		r.handleDeregister(w, req)
	case sub == "/heartbeat" && req.Method == http.MethodPost:
		r.handleHeartbeat(w, req)
	case sub == "/events" && req.Method == http.MethodGet:
		r.handleEvents(w, req)
	case sub == "/connect" && req.Method == http.MethodPost:
		r.handleConnect(w, req)
	case strings.HasPrefix(sub, "/connects/") && req.Method == http.MethodPost:
		r.handleConnectResponse(w, req)
	default:
		http.NotFound(w, req)
	}
}

func testRealmJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (r *testRealmRendezvous) handleRegister(w http.ResponseWriter, req *http.Request) {
	token, ok := r.bearer(req)
	if !ok || token != r.token {
		testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "unauthorized"})
		return
	}
	var body struct {
		Addresses []string `json:"addresses"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		testRealmJSON(w, http.StatusBadRequest, ErrorResponse{Error: "bad_request"})
		return
	}
	if len(body.Addresses) == 0 {
		testRealmJSON(w, http.StatusBadRequest, ErrorResponse{Error: "no_addresses"})
		return
	}
	r.mu.Lock()
	r.registerCount++
	id := fmt.Sprintf("sess-%d", r.registerCount)
	r.sessions[id] = true
	r.currentSession = id
	r.currentAddrs = append([]string(nil), body.Addresses...)
	r.mu.Unlock()
	testRealmJSON(w, http.StatusOK, RegisterResponse{SessionID: id, TTL: 60})
}

func (r *testRealmRendezvous) handleDeregister(w http.ResponseWriter, req *http.Request) {
	session, ok := r.bearer(req)
	if !ok {
		testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "unauthorized"})
		return
	}
	r.mu.Lock()
	if r.sessions[session] {
		r.sessions[session] = false
		r.deregisterCount++
		r.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	r.mu.Unlock()
	testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "invalid_session"})
}

func (r *testRealmRendezvous) handleHeartbeat(w http.ResponseWriter, req *http.Request) {
	session, ok := r.bearer(req)
	if !ok {
		testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "unauthorized"})
		return
	}
	var body HeartbeatRequest
	_ = json.NewDecoder(req.Body).Decode(&body)
	r.mu.Lock()
	if !r.sessions[session] {
		r.mu.Unlock()
		testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "invalid_session"})
		return
	}
	r.heartbeatCount++
	r.mu.Unlock()
	testRealmJSON(w, http.StatusOK, HeartbeatResponse{TTL: 60})
}

func (r *testRealmRendezvous) handleEvents(w http.ResponseWriter, req *http.Request) {
	session, ok := r.bearer(req)
	if !ok || !r.validSession(session) {
		testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "invalid_session"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	select {
	case r.eventsOpened <- struct{}{}:
	default:
	}
	for {
		select {
		case ev := <-r.eventsCh:
			data, err := json.Marshal(ev)
			if err != nil {
				return
			}
			if _, err := fmt.Fprintf(w, "event: punch\ndata: %s\n\n", data); err != nil {
				return
			}
			flusher.Flush()
		case <-req.Context().Done():
			return
		}
	}
}

func (r *testRealmRendezvous) handleConnect(w http.ResponseWriter, req *http.Request) {
	token, ok := r.bearer(req)
	if !ok || token != r.token {
		testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "unauthorized"})
		return
	}
	var body ConnectRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil || len(body.Addresses) == 0 {
		testRealmJSON(w, http.StatusBadRequest, ErrorResponse{Error: "bad_request"})
		return
	}
	r.mu.Lock()
	addrs := append([]string(nil), r.currentAddrs...)
	active := r.currentSession != "" && r.sessions[r.currentSession]
	r.connectCount++
	r.mu.Unlock()
	if !active || len(addrs) == 0 {
		testRealmJSON(w, http.StatusServiceUnavailable, ErrorResponse{Error: "no_server"})
		return
	}
	ev := PunchEvent{
		Addresses:     append([]string(nil), body.Addresses...),
		PunchMetadata: body.PunchMetadata,
	}
	select {
	case r.eventsCh <- ev:
	case <-req.Context().Done():
		return
	case <-time.After(2 * time.Second):
		testRealmJSON(w, http.StatusServiceUnavailable, ErrorResponse{Error: "no_event_stream"})
		return
	}
	testRealmJSON(w, http.StatusOK, ConnectResponse{
		Addresses:     addrs,
		PunchMetadata: body.PunchMetadata,
	})
}

func (r *testRealmRendezvous) handleConnectResponse(w http.ResponseWriter, req *http.Request) {
	session, ok := r.bearer(req)
	if !ok || !r.validSession(session) {
		testRealmJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "invalid_session"})
		return
	}
	var body struct {
		Addresses []string `json:"addresses"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil || len(body.Addresses) == 0 {
		testRealmJSON(w, http.StatusBadRequest, ErrorResponse{Error: "bad_request"})
		return
	}
	r.mu.Lock()
	r.connectResponseCount++
	r.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func newTestRealmEchoSTUN(t *testing.T) net.PacketConn {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := stun.New()
			if err := stun.Decode(buf[:n], msg); err != nil || msg.Type != stun.BindingRequest {
				continue
			}
			ap, err := netip.ParseAddrPort(addr.String())
			if err != nil {
				continue
			}
			resp := buildSTUNBindingResponse(nil, msg.TransactionID, ap, ap)
			if resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	return pc
}

type testRealmPacket struct {
	data []byte
	addr net.Addr
}

func startTestRealmPump(conn net.PacketConn) <-chan testRealmPacket {
	out := make(chan testRealmPacket, 32)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			data := append([]byte(nil), buf[:n]...)
			select {
			case out <- testRealmPacket{data: data, addr: addr}:
			default:
			}
		}
	}()
	return out
}

func testRealmWaitFor(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func testRealmWaitPacket(t *testing.T, ch <-chan testRealmPacket, timeout time.Duration, want string) testRealmPacket {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case pkt := <-ch:
			if string(pkt.data) == want {
				return pkt
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for packet %q", want)
		}
	}
}

func testRealmServerConfig(serverURL, stunAddr string, heartbeat time.Duration) *Config {
	return &Config{
		Url:               serverURL,
		StunServers:       []string{stunAddr},
		IpMode:            "v4",
		StunTimeout:       int64(time.Second),
		PunchTimeout:      int64(3 * time.Second),
		HeartbeatInterval: int64(heartbeat),
	}
}

func TestRealmConnClientServerOverRendezvous(t *testing.T) {
	rdv := newTestRealmRendezvous(t, "realm-token", "test-realm")
	stunConn := newTestRealmEchoSTUN(t)
	stunAddr := stunConn.LocalAddr().String()

	rawServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverPort := rawServer.LocalAddr().(*net.UDPAddr).Port
	serverURL := rdv.realmURL() + "?lport=" + strconv.Itoa(serverPort)
	serverConn, err := NewConnServer(context.Background(), testRealmServerConfig(serverURL, stunAddr, 100*time.Millisecond), rawServer)
	if err != nil {
		_ = rawServer.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverConn.Close() })
	serverData := startTestRealmPump(serverConn)

	select {
	case <-rdv.eventsOpened:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server events stream")
	}

	dialer := &internet.MaskDialer{
		OwnerCtx: context.Background(),
		DialUDPFrom: func(ctx context.Context, dest xnet.Destination, network string, localPort uint16) (net.PacketConn, net.Addr, error) {
			if network != "udp4" {
				return nil, nil, fmt.Errorf("unexpected network %q", network)
			}
			if localPort != 0 {
				return nil, nil, fmt.Errorf("unexpected local port %d", localPort)
			}
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			return pc, pc.LocalAddr(), nil
		},
	}
	dest := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), 4433)
	clientCfg := &Config{
		Url:          rdv.realmURL(),
		StunServers:  []string{stunAddr},
		IpMode:       "v4",
		StunTimeout:  int64(time.Second),
		PunchTimeout: int64(3 * time.Second),
	}
	clientConn, err := NewConnClient(context.Background(), clientCfg, nil, &dest, dialer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientConn.Close() })

	udpClient, ok := clientConn.(*realmClientUDPConn)
	if !ok {
		t.Fatalf("client conn type = %T, want *realmClientUDPConn", clientConn)
	}
	wrong := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}
	n, err := clientConn.WriteTo([]byte("ping"), wrong)
	if err != nil || n != len("ping") {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	pkt := testRealmWaitPacket(t, serverData, 2*time.Second, "ping")
	clientPort := clientConn.LocalAddr().(*net.UDPAddr).Port
	if got := pkt.addr.(*net.UDPAddr).Port; got != clientPort {
		t.Fatalf("source port = %d, want %d", got, clientPort)
	}

	n, oobn, err := udpClient.WriteMsgUDP([]byte("ping-msg"), nil, wrong)
	if err != nil || n != len("ping-msg") || oobn != 0 {
		t.Fatalf("WriteMsgUDP = %d, %d, %v", n, oobn, err)
	}
	testRealmWaitPacket(t, serverData, 2*time.Second, "ping-msg")

	if _, err := serverConn.WriteTo([]byte("pong"), clientConn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 128)
	n, from, err := clientConn.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "pong" {
		t.Fatalf("read = %q, want pong", buf[:n])
	}
	if got := from.(*net.UDPAddr).Port; got != serverPort {
		t.Fatalf("from port = %d, want %d", got, serverPort)
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	testRealmWaitFor(t, 2*time.Second, func() bool {
		rdv.mu.Lock()
		defer rdv.mu.Unlock()
		return rdv.heartbeatCount > 0 && rdv.connectResponseCount > 0
	}, "server heartbeat and connect response")

	if err := clientConn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := serverConn.Close(); err != nil {
		t.Fatal(err)
	}
	testRealmWaitFor(t, time.Second, func() bool {
		rdv.mu.Lock()
		defer rdv.mu.Unlock()
		return rdv.deregisterCount == 1
	}, "deregister on close")
}

func TestRealmServerReRegistersAfterSessionInvalid(t *testing.T) {
	rdv := newTestRealmRendezvous(t, "realm-token", "test-realm")
	stunConn := newTestRealmEchoSTUN(t)

	rawServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverPort := rawServer.LocalAddr().(*net.UDPAddr).Port
	serverURL := rdv.realmURL() + "?lport=" + strconv.Itoa(serverPort)
	serverConn, err := NewConnServer(context.Background(), testRealmServerConfig(serverURL, stunConn.LocalAddr().String(), 50*time.Millisecond), rawServer)
	if err != nil {
		_ = rawServer.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = serverConn.Close() })
	_ = startTestRealmPump(serverConn)

	select {
	case <-rdv.eventsOpened:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first events stream")
	}
	rdv.mu.Lock()
	firstSession := rdv.currentSession
	rdv.mu.Unlock()
	if firstSession == "" {
		t.Fatal("server did not register")
	}

	if got := rdv.invalidateCurrentSession(); got != firstSession {
		t.Fatalf("invalidated session = %q, want %q", got, firstSession)
	}
	rdv.mu.Lock()
	heartbeatsBeforeReregister := rdv.heartbeatCount
	rdv.mu.Unlock()
	select {
	case <-rdv.eventsOpened:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for events stream after re-register")
	}
	testRealmWaitFor(t, 2*time.Second, func() bool {
		rdv.mu.Lock()
		defer rdv.mu.Unlock()
		return rdv.registerCount >= 2
	}, "second registration")
	rt := serverConn.(*realmServerConn).runtime
	testRealmWaitFor(t, 2*time.Second, func() bool {
		id := rt.currentSession().id
		return id != "" && id != firstSession
	}, "new session id")
	testRealmWaitFor(t, 2*time.Second, func() bool {
		rdv.mu.Lock()
		defer rdv.mu.Unlock()
		return rdv.heartbeatCount > heartbeatsBeforeReregister
	}, "heartbeat after re-register")
	if err := serverConn.Close(); err != nil {
		t.Fatal(err)
	}
	testRealmWaitFor(t, time.Second, func() bool {
		rdv.mu.Lock()
		defer rdv.mu.Unlock()
		return rdv.deregisterCount == 1
	}, "deregister after re-register")
}

func TestRealmIPModeAndSTUNServers(t *testing.T) {
	tests := []struct {
		mode    string
		family  AddrFamily
		network string
		wantErr bool
	}{
		{"", AddrFamilyAny, "udp", false},
		{"dual", AddrFamilyAny, "udp", false},
		{" V4 ", AddrFamilyIPv4, "udp4", false},
		{"v6", AddrFamilyIPv6, "udp6", false},
		{"v9", AddrFamilyAny, "", true},
	}
	for _, tt := range tests {
		family, network, err := realmIPMode(tt.mode)
		if tt.wantErr {
			if err == nil {
				t.Errorf("realmIPMode(%q) unexpectedly succeeded", tt.mode)
			}
			continue
		}
		if err != nil {
			t.Errorf("realmIPMode(%q): %v", tt.mode, err)
			continue
		}
		if family != tt.family || network != tt.network {
			t.Errorf("realmIPMode(%q) = %v, %q; want %v, %q", tt.mode, family, network, tt.family, tt.network)
		}
	}

	addr, err := ParseAddr("realm+http://token@example.com/r?stun=query1.example:3478&stun=query2.example")
	if err != nil {
		t.Fatal(err)
	}
	if got := realmSTUNServers(addr, []string{"config.example:3478"}); len(got) != 2 || got[0] != "query1.example:3478" || got[1] != "query2.example" {
		t.Errorf("query STUN servers = %v", got)
	}
	addr, err = ParseAddr("realm+http://token@example.com/r")
	if err != nil {
		t.Fatal(err)
	}
	if got := realmSTUNServers(addr, []string{"config.example:3478"}); len(got) != 1 || got[0] != "config.example:3478" {
		t.Errorf("configured STUN servers = %v", got)
	}
	defaults := realmSTUNServers(addr, nil)
	if len(defaults) != 3 || defaults[0] != "stun.nextcloud.com:3478" || defaults[1] != "stun.sip.us:3478" || defaults[2] != "global.stun.twilio.com:3478" {
		t.Errorf("default STUN servers = %v", defaults)
	}
}

func TestNewConnClientValidation(t *testing.T) {
	validURL := "realm+http://token@example.com/r"
	dest := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), 4433)
	tests := []struct {
		name   string
		config *Config
		dest   *xnet.Destination
		want   string
	}{
		{"nil config", nil, &dest, "config is required"},
		{"invalid url", &Config{Url: "https://token@example.com/r"}, &dest, "invalid realm address scheme"},
		{"invalid ip mode", &Config{Url: validURL, IpMode: "v9"}, &dest, "invalid ipMode"},
		{"negative stun timeout", &Config{Url: validURL, IpMode: "v4", StunTimeout: -1}, &dest, "stunTimeout must not be negative"},
		{"negative punch timeout", &Config{Url: validURL, IpMode: "v4", PunchTimeout: -1}, &dest, "punchTimeout must not be negative"},
		{"negative heartbeat", &Config{Url: validURL, IpMode: "v4", HeartbeatInterval: -1}, &dest, "heartbeatInterval must not be negative"},
		{"negative port mapping", &Config{Url: validURL, IpMode: "v4", PortMapping: &PortMapping{Enabled: true, Timeout: -1}}, &dest, "portMapping.timeout must not be negative"},
		{"nil dest", &Config{Url: validURL, IpMode: "v4"}, nil, "destination is required"},
		{"no dialer binding", &Config{Url: validURL, IpMode: "v4"}, &dest, "system dialer does not support UDP socket binding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewConnClient(context.Background(), tt.config, nil, tt.dest, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestNewConnClientDialerBinding(t *testing.T) {
	dest := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), 4433)
	cfg := &Config{
		Url:    "realm+http://token@example.com/r?lport=4242",
		IpMode: "v4",
	}
	var gotNetwork string
	var gotPort uint16
	var gotDest xnet.Destination
	called := false
	dialer := &internet.MaskDialer{
		DialUDPFrom: func(ctx context.Context, d xnet.Destination, network string, localPort uint16) (net.PacketConn, net.Addr, error) {
			called = true
			gotDest = d
			gotNetwork = network
			gotPort = localPort
			return nil, nil, errors.New("boom")
		},
	}
	_, err := NewConnClient(context.Background(), cfg, nil, &dest, dialer)
	if err == nil || !strings.Contains(err.Error(), "open UDP socket: boom") {
		t.Fatalf("error = %v", err)
	}
	if !called || gotNetwork != "udp4" || gotPort != 4242 || gotDest != dest {
		t.Fatalf("dialer called=%v network=%q port=%d dest=%v", called, gotNetwork, gotPort, gotDest)
	}

	noSocket := &internet.MaskDialer{
		DialUDPFrom: func(ctx context.Context, d xnet.Destination, network string, localPort uint16) (net.PacketConn, net.Addr, error) {
			return nil, nil, nil
		},
	}
	if _, err := NewConnClient(context.Background(), cfg, nil, &dest, noSocket); err == nil || !strings.Contains(err.Error(), "UDP socket is nil") {
		t.Fatalf("nil socket error = %v", err)
	}
}

func TestNewConnServerValidation(t *testing.T) {
	validURL := "realm+http://token@example.com/r"

	if _, err := NewConnServer(context.Background(), nil, nil); err == nil || !strings.Contains(err.Error(), "config is required") {
		t.Fatalf("nil config error = %v", err)
	}
	if _, err := NewConnServer(context.Background(), &Config{Url: validURL}, nil); err == nil || !strings.Contains(err.Error(), "UDP socket is required") {
		t.Fatalf("nil conn error = %v", err)
	}

	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tests := []struct {
		name string
		cfg  *Config
		conn net.PacketConn
		want string
	}{
		{"invalid url", &Config{Url: "https://token@example.com/r"}, raw, "invalid realm address scheme"},
		{"invalid ip mode", &Config{Url: validURL, IpMode: "v9"}, raw, "invalid ipMode"},
		{"negative stun timeout", &Config{Url: validURL, IpMode: "v4", StunTimeout: -1}, raw, "stunTimeout must not be negative"},
		{"lport mismatch", &Config{Url: validURL + "?lport=1", IpMode: "v4"}, raw, "does not match UDP listening port"},
		{"ip mode mismatch", &Config{Url: validURL, IpMode: "v6"}, raw, "does not match UDP listening address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewConnServer(context.Background(), tt.cfg, tt.conn)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}

	stunConn := newTestRealmEchoSTUN(t)
	stunURL := validURL
	stunCfg := &Config{
		Url:         stunURL,
		StunServers: []string{"127.0.0.1:1"},
		IpMode:      "v4",
		StunTimeout: int64(100 * time.Millisecond),
	}
	if _, err := NewConnServer(context.Background(), stunCfg, raw); err == nil || !strings.Contains(err.Error(), "STUN discovery") {
		t.Fatalf("STUN failure error = %v", err)
	}

	badRendezvous := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer badRendezvous.Close()
	badURL := "realm+http://token@" + strings.TrimPrefix(badRendezvous.URL, "http://") + "/r"
	regCfg := &Config{
		Url:         badURL,
		StunServers: []string{stunConn.LocalAddr().String()},
		IpMode:      "v4",
		StunTimeout: int64(time.Second),
	}
	if _, err := NewConnServer(context.Background(), regCfg, raw); err == nil || !strings.Contains(err.Error(), "register") {
		t.Fatalf("register failure error = %v", err)
	}
}

func TestRealmConfigHTTPClient(t *testing.T) {
	plain := &Config{}
	if c := plain.realmHTTPClient(); c != nil {
		t.Fatalf("plain http client = %#v, want nil", c)
	}
	insecure := &Config{Insecure: true}
	c := insecure.realmHTTPClient()
	if c == nil {
		t.Fatal("insecure http client is nil")
	}
	transport, ok := c.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil || !transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("insecure transport = %#v", c.Transport)
	}
	if transport.Proxy == nil {
		t.Error("cloned transport lost proxy configuration")
	}
}
