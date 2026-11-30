package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Server is an HTTP proxy server.
type Server struct {
	config        *ServerConfig
	policyManager policy.Manager
}

// NewServer creates a new HTTP inbound handler.
func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	v := core.MustFromContext(ctx)
	s := &Server{
		config:        config,
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}

	return s, nil
}

func (s *Server) policy() policy.Session {
	config := s.config
	p := s.policyManager.ForLevel(config.UserLevel)
	return p
}

// Network implements proxy.Inbound.
func (*Server) Network() []net.Network {
	return []net.Network{net.Network_TCP, net.Network_UNIX}
}

func isTimeout(err error) bool {
	nerr, ok := errors.Cause(err).(net.Error)
	return ok && nerr.Timeout()
}

func parseBasicAuth(auth string) (username, password string, ok bool) {
	const prefix = "Basic "
	if !strings.HasPrefix(auth, prefix) {
		return
	}
	c, err := base64.StdEncoding.DecodeString(auth[len(prefix):])
	if err != nil {
		return
	}
	cs := string(c)
	s := strings.IndexByte(cs, ':')
	if s < 0 {
		return
	}
	return cs[:s], cs[s+1:], true
}

type readerOnly struct {
	io.Reader
}

func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	return s.ProcessWithFirstbyte(ctx, network, conn, dispatcher)
}

// Firstbyte is for forwarded conn from SOCKS inbound
// Because it needs first byte to choose protocol
// We need to add it back
// Other parts are the same as the process function
func (s *Server) ProcessWithFirstbyte(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher, firstbyte ...byte) error {
	inbound := session.InboundFromContext(ctx)
	inbound.OnlineContext = ctx
	inbound.Name = "http"
	inbound.CanSpliceCopy = 2
	inbound.User = &protocol.MemoryUser{
		Level: s.config.UserLevel,
	}
	if !proxy.IsRAWTransportWithoutSecurity(conn) {
		inbound.CanSpliceCopy = 3
	}
	var reader *bufio.Reader
	if len(firstbyte) > 0 {
		readerWithoutFirstbyte := bufio.NewReaderSize(readerOnly{conn}, buf.Size)
		multiReader := io.MultiReader(bytes.NewReader(firstbyte), readerWithoutFirstbyte)
		reader = bufio.NewReaderSize(multiReader, buf.Size)
	} else {
		reader = bufio.NewReaderSize(readerOnly{conn}, buf.Size)
	}

Start:
	if err := conn.SetReadDeadline(time.Now().Add(s.policy().Timeouts.Handshake)); err != nil {
		errors.LogInfoInner(ctx, err, "failed to set read deadline")
	}

	request, err := http.ReadRequest(reader)
	if err != nil {
		return errors.New("failed to read http request").Base(err)
	}

	if len(s.config.Accounts) > 0 {
		user, pass, ok := parseBasicAuth(request.Header.Get("Proxy-Authorization"))
		if !ok || !s.config.HasAccount(user, pass) {
			return common.Error2(conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n")))
		}
		if inbound != nil {
			inbound.User.Email = user
		}
	}

	errors.LogInfo(ctx, "request to Method [", request.Method, "] Host [", request.Host, "] with URL [", request.URL, "]")
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		errors.LogDebugInner(ctx, err, "failed to clear read deadline")
	}

	defaultPort := net.Port(80)
	if strings.EqualFold(request.URL.Scheme, "https") {
		defaultPort = net.Port(443)
	}
	host := request.Host
	if host == "" {
		host = request.URL.Host
	}
	dest, err := http_proto.ParseHost(host, defaultPort)
	if err != nil {
		return errors.New("malformed proxy host: ", host).Base(err)
	}
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   conn.RemoteAddr(),
		To:     request.URL,
		Status: log.AccessAccepted,
		Reason: "",
		Email:  inbound.User.Email,
	})

	if strings.EqualFold(request.Method, "CONNECT") {
		return s.handleConnect(ctx, request, reader, conn, dest, dispatcher, inbound)
	}

	keepAlive := (strings.TrimSpace(strings.ToLower(request.Header.Get("Proxy-Connection"))) == "keep-alive")

	err = s.handlePlainHTTP(ctx, request, conn, dest, dispatcher)
	if err == errWaitAnother {
		if keepAlive {
			goto Start
		}
		err = nil
	}

	return err
}

func (s *Server) handleConnect(ctx context.Context, _ *http.Request, buffer *bufio.Reader, conn stat.Connection, dest net.Destination, dispatcher routing.Dispatcher, inbound *session.Inbound) error {
	_, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	if err != nil {
		return errors.New("failed to write back OK response").Base(err)
	}

	reader := buf.NewReader(conn)
	if buffer.Buffered() > 0 {
		payload, err := buf.ReadFrom(io.LimitReader(buffer, int64(buffer.Buffered())))
		if err != nil {
			return err
		}
		reader = &buf.BufferedReader{Reader: reader, Buffer: payload}
		buffer = nil
	}

	if inbound.CanSpliceCopy == 2 {
		inbound.CanSpliceCopy = 1
	}
	if err := dispatcher.DispatchLink(
		ctx, dest, &transport.Link{
			Reader: reader,
			Writer: buf.NewWriter(conn),
		},
	); err != nil {
		return errors.New("failed to dispatch request").Base(err)
	}
	return nil
}

var errWaitAnother = errors.New("keep alive")

func (s *Server) handlePlainHTTP(ctx context.Context, request *http.Request, client net.Conn, dest net.Destination, dispatcher routing.Dispatcher) (result error) {
	if !s.config.AllowTransparent && request.URL.Host == "" {
		// RFC 2068 (HTTP/1.1) requires URL to be absolute URL in HTTP proxy.
		return writePlainHTTPError(client, http.StatusBadRequest)
	}

	if len(request.URL.Host) > 0 {
		request.Host = request.URL.Host
	}
	http_proto.RemoveHopByHopHeaders(request.Header)

	// Prevent UA from being set to golang's default ones
	if request.Header.Get("User-Agent") == "" {
		request.Header.Set("User-Agent", "")
	}

	content := &session.Content{Protocol: "http/1.1"}

	content.SetAttribute(":method", strings.ToUpper(request.Method))
	content.SetAttribute(":path", request.URL.Path)
	for key := range request.Header {
		value := request.Header.Get(key)
		content.SetAttribute(strings.ToLower(key), value)
	}

	ctx = session.ContextWithContent(ctx, content)

	route, cancel := context.WithCancel(ctx)
	route = session.ContextWithOutbounds(route, []*session.Outbound{{}})
	input := buf.NewInbox(route, policy.BufferPolicyFromContext(ctx).PerConnection)
	reader, pipeWriter := io.Pipe()
	output := plainHTTPReply{PipeWriter: pipeWriter, done: done.New()}
	stop := context.AfterFunc(ctx, func() {
		client.Close()
		output.CloseWithError(ctx.Err())
	})
	defer stop()

	request.Header.Set("Connection", "close")
	body := &plainHTTPBody{ReadCloser: request.Body, remaining: request.ContentLength}
	if request.ContentLength != 0 {
		request.Body = body
	}

	sent := make(chan error, 1)
	drain := false
	defer func() {
		reader.Close()
		if drain {
			select {
			case err := <-sent:
				if err != nil {
					cancel()
					result = err
				}
				input.Close()
				return
			case <-route.Done():
			}
		}
		cancel()
		if request.ContentLength != 0 && !body.consumed.Load() {
			client.Close()
		}
		if err := <-sent; drain && err != nil {
			result = err
		}
	}()
	go func() {
		writer := buf.NewBufferedWriter(input)
		common.Must(writer.SetBuffered(false))
		err := request.Write(writer)
		if err != nil && errors.Cause(err) != io.ErrClosedPipe {
			output.CloseWithError(err)
		}
		sent <- err
	}()
	go func() {
		defer cancel()
		if err := dispatcher.DispatchLink(route, dest, &transport.Link{Reader: input, Writer: output}); err != nil {
			output.CloseWithError(err)
			return
		}
		select {
		case <-output.done.Wait():
		case <-route.Done():
		}
	}()

	continued := false
	response, err := readResponseAndHandle100Continue(bufio.NewReaderSize(reader, buf.Size), request, client, &continued)
	if err != nil {
		errors.LogWarningInner(ctx, err, "failed to read response from ", request.Host)
		return writePlainHTTPError(client, http.StatusServiceUnavailable)
	}

	http_proto.RemoveHopByHopHeaders(response.Header)
	expectContinue := strings.EqualFold(strings.TrimSpace(request.Header.Get("Expect")), "100-continue")
	acceptBody := continued || !expectContinue || request.ContentLength == 0 || body.consumed.Load()
	response.Close = response.ContentLength < 0 || !acceptBody
	if !response.Close {
		response.Header.Set("Proxy-Connection", "keep-alive")
		response.Header.Set("Connection", "keep-alive")
		response.Header.Set("Keep-Alive", "timeout=60")
	}
	if err := response.Write(client); err != nil {
		return errors.New("failed to write response").Base(err)
	}
	drain = acceptBody
	if !response.Close {
		return errWaitAnother
	}
	return nil
}

type plainHTTPBody struct {
	io.ReadCloser
	remaining int64
	consumed  atomic.Bool
}

func (b *plainHTTPBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	if b.remaining == 0 || err == io.EOF {
		b.consumed.Store(true)
	}
	return n, err
}

type plainHTTPReply struct {
	*io.PipeWriter
	done *done.Instance
}

func (w plainHTTPReply) Close() error {
	return w.CloseWithError(nil)
}

func (w plainHTTPReply) CloseWithError(err error) error {
	defer w.done.Close()
	return w.PipeWriter.CloseWithError(err)
}

func (w plainHTTPReply) WriteMultiBuffer(batch buf.MultiBuffer) error {
	return (&buf.SequentialWriter{Writer: w.PipeWriter}).WriteMultiBuffer(batch)
}

func (w plainHTTPReply) MuxReplyDestination() (buf.Writer, func(buf.Writer) buf.Writer) {
	return w, nil
}

func writePlainHTTPError(client io.Writer, status int) error {
	return common.Error2(fmt.Fprintf(client, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\nProxy-Connection: close\r\n\r\n",
		status, http.StatusText(status)))
}

// Forward provisional responses before parsing the final response.
func readResponseAndHandle100Continue(r *bufio.Reader, req *http.Request, writer io.Writer, continued ...*bool) (*http.Response, error) {
	for {
		prefix, err := r.Peek(12)
		if err != nil || !bytes.HasPrefix(prefix, []byte("HTTP/1.")) || prefix[9] != '1' {
			return http.ReadResponse(r, req)
		}
		isContinue := bytes.Equal(prefix[9:12], []byte("100"))
		var header []byte
		for !bytes.HasSuffix(header, []byte("\r\n\r\n")) {
			line, err := r.ReadSlice('\n')
			if err != nil {
				return nil, err
			}
			header = append(header, line...)
			if len(header) > 1024 {
				return nil, errors.New("too big http 1xx response")
			}
		}
		if _, err := writer.Write(header); err != nil {
			return nil, err
		}
		if isContinue && len(continued) != 0 {
			*continued[0] = true
		}
	}
}

func init() {
	common.Must(common.RegisterConfig((*ServerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewServer(ctx, config.(*ServerConfig))
	}))
}
