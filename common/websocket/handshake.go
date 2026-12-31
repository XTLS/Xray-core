package websocket

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/net/http/httpguts"
)

// The headers of a handshake in the order of Chrome 159, Firefox 162 and Safari 27.3, others go to the place of "".
var (
	chromiumOrder = []string{
		"Host", "Connection", "Pragma", "Cache-Control", "User-Agent", "Upgrade", "Origin", "Sec-WebSocket-Version", "Accept-Encoding",
		"Accept-Language", "", "Cookie", "Sec-WebSocket-Key", "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol",
	}
	firefoxOrder = []string{
		"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-WebSocket-Version", "Origin", "Sec-WebSocket-Protocol",
		"Sec-WebSocket-Extensions", "", "Sec-WebSocket-Key", "Connection", "Cookie", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site",
		"Pragma", "Cache-Control", "Upgrade",
	}
	safariOrder = []string{
		"Host", "Origin", "Pragma", "Sec-Fetch-Site", "Sec-WebSocket-Protocol", "Sec-WebSocket-Version", "Sec-Fetch-Mode", "User-Agent",
		"Sec-WebSocket-Extensions", "Cache-Control", "Sec-Fetch-Dest", "Accept", "Accept-Language", "Priority", "Accept-Encoding", "", "Cookie",
		"Sec-WebSocket-Key", "Connection", "Upgrade",
	}
)

// Client does the handshake on conn. header needs a Host, an empty value leaves a header out.
func Client(ctx context.Context, conn net.Conn, path string, header http.Header) (*Conn, error) {
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	u, err := url.Parse("ws://host" + path)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
	header.Set("Sec-WebSocket-Version", "13")
	header.Set("Sec-WebSocket-Key", key)
	order, extensions := chromiumOrder, "permessage-deflate; client_max_window_bits"
	userAgent := header.Get("User-Agent")
	firefox := strings.Contains(userAgent, "Firefox/")
	if firefox {
		order, extensions = firefoxOrder, "permessage-deflate"
	} else if strings.Contains(userAgent, "Safari/") && !strings.Contains(userAgent, "Chrome/") {
		order, extensions = safariOrder, "permessage-deflate"
	}
	header.Set("Sec-WebSocket-Extensions", extensions)
	if _, err := conn.Write(request(u.RequestURI(), header, order)); err != nil {
		return nil, err
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != accept(key) {
		return nil, errors.New("the server answered ", resp.Status)
	}
	return &Conn{Conn: conn, reader: reader, client: true, firefox: firefox}, nil
}

func request(uri string, header http.Header, order []string) []byte {
	b := []byte("GET " + uri + " HTTP/1.1\r\n")
	newlines := strings.NewReplacer("\r", " ", "\n", " ")
	add := func(name string, values []string) {
		for _, value := range values {
			if value = strings.TrimSpace(newlines.Replace(value)); value != "" {
				b = append(b, name+": "+value+"\r\n"...)
			}
		}
	}
	for _, name := range order {
		if name != "" {
			add(name, header.Values(name)) // Sec-WebSocket-Key, not Sec-Websocket-Key
			continue
		}
		for _, other := range slices.Sorted(maps.Keys(header)) {
			if !slices.ContainsFunc(order, func(s string) bool { return strings.EqualFold(s, other) }) {
				add(other, header[other])
			}
		}
	}
	return append(b, "\r\n"...)
}

func accept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// Upgrade answers the handshake of a client, protocol is its Sec-WebSocket-Protocol or empty.
func Upgrade(w http.ResponseWriter, r *http.Request, protocol string) (*Conn, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	nonce, _ := base64.StdEncoding.DecodeString(key)
	if r.Method != http.MethodGet || len(nonce) != 16 || r.Header.Get("Sec-WebSocket-Version") != "13" ||
		!httpguts.HeaderValuesContainsToken(r.Header["Connection"], "upgrade") ||
		!httpguts.HeaderValuesContainsToken(r.Header["Upgrade"], "websocket") {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return nil, errors.New("not a handshake")
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept(key) + "\r\n"
	if protocol != "" {
		resp += "Sec-WebSocket-Protocol: " + protocol + "\r\n"
	}
	if _, err := conn.Write([]byte(resp + "\r\n")); err != nil {
		conn.Close()
		return nil, err
	}
	return &Conn{Conn: conn, reader: rw.Reader}, nil
}
