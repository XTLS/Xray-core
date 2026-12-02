package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

type client struct {
	base  *url.URL
	token string
	http  *http.Client
	ws    websocket.Dialer
}

func newClient(address, token string) (*client, error) {
	if address == "" {
		return nil, fmt.Errorf("server address is required")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	ws := websocket.Dialer{HandshakeTimeout: 10 * time.Second, Proxy: transport.Proxy}
	if socket, ok := strings.CutPrefix(address, "unix:"); ok {
		if !filepath.IsAbs(socket) {
			return nil, fmt.Errorf("Unix socket path must be absolute")
		}
		address = "http://localhost"
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
		transport.DialContext, transport.Proxy = dial, nil
		ws.NetDialContext, ws.Proxy = dial, nil
	} else if !strings.Contains(address, "://") {
		address = "http://" + address
	}
	endpoint, err := url.Parse(address)
	if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") ||
		endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, fmt.Errorf("invalid API server address")
	}
	return &client{
		base: endpoint, token: token, ws: ws,
		http: &http.Client{
			Transport: transport, Timeout: 35 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *client) endpoint(path string) (*url.URL, error) {
	relative, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || relative.IsAbs() || relative.Host != "" {
		return nil, fmt.Errorf("API path must start with a single slash")
	}
	endpoint := *c.base
	endpoint.Path = strings.TrimRight(endpoint.Path, "/") + relative.Path
	endpoint.RawPath = strings.TrimRight(c.base.EscapedPath(), "/") + relative.EscapedPath()
	endpoint.RawQuery = relative.RawQuery
	return &endpoint, nil
}

func (c *client) headers() http.Header {
	headers := make(http.Header)
	headers.Set("Accept", "application/json")
	if c.token != "" {
		headers.Set("Authorization", "Bearer "+c.token)
	}
	return headers
}

func (c *client) call(ctx context.Context, request request) ([]byte, error) {
	endpoint, err := c.endpoint(request.path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, request.method, endpoint.String(), bytes.NewReader(request.body))
	if err != nil {
		return nil, err
	}
	req.Header = c.headers()
	if len(request.body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("API response exceeds 32 MiB")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return data, responseError(resp.Status, data)
	}
	if len(data) == 0 {
		data = []byte("null")
	}
	return data, nil
}

func responseError(status string, data []byte) error {
	var response struct {
		Error struct{ Code, Message string }
	}
	if json.Unmarshal(data, &response) == nil && response.Error.Code != "" {
		return fmt.Errorf("%s (%s): %s", status, response.Error.Code, response.Error.Message)
	}
	return fmt.Errorf("API returned %s", status)
}

func (c *client) watch(ctx context.Context, path string, output func([]byte) error) error {
	endpoint, err := c.endpoint(path)
	if err != nil {
		return err
	}
	if endpoint.Scheme == "https" {
		endpoint.Scheme = "wss"
	} else {
		endpoint.Scheme = "ws"
	}
	conn, resp, err := c.ws.DialContext(ctx, endpoint.String(), c.headers())
	if err != nil {
		if resp != nil {
			defer resp.Body.Close()
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			return responseError(resp.Status, data)
		}
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadLimit(1 << 20)
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			if ctx.Err() != nil || websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				return ctx.Err()
			}
			return err
		}
		if err := output(data); err != nil {
			return err
		}
	}
}
