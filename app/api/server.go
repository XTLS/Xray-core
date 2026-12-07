// Package api provides Xray's native HTTP management feature.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/xtls/xray-core/app/api/config"
	"github.com/xtls/xray-core/common"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
)

type Server struct {
	instance *core.Instance
	config   config.Config
	started  time.Time

	http   *http.Server
	direct net.Listener
	tunnel *virtualOutbound
	cancel context.CancelFunc

	managementMu sync.Mutex
	inboundMu    sync.RWMutex // serializes user operations and inbound replacement
	streamMu     sync.Mutex
	streams      int
}

func (*Server) Type() interface{} { return (*Server)(nil) }

func (s *Server) Start() error {
	s.started = time.Now()
	if s.config.Listen != "" {
		network, address, mode, err := config.ListenAddress(s.config.Listen)
		if err != nil {
			return err
		}
		s.direct, err = net.Listen(network, address)
		if err != nil {
			return err
		}
		if tcp, ok := s.direct.Addr().(*net.TCPAddr); ok && !tcp.IP.IsLoopback() && s.config.Token == "" {
			xerrors.LogWarning(context.Background(), "API is listening on a non-loopback TCP address without a token")
		}
		if network == "unix" {
			if err := os.Chmod(address, mode); err != nil {
				s.direct.Close()
				s.direct = nil
				return err
			}
		}
	}

	if s.config.Tag != "" {
		manager, ok := s.instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
		if !ok {
			_ = s.Close()
			return errors.New("API tag requires an outbound manager")
		}
		tunnel := newVirtualOutbound(s.config.Tag)
		if err := manager.AddHandler(context.Background(), tunnel); err != nil {
			_ = s.Close()
			return err
		}
		s.tunnel = tunnel
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.http = &http.Server{
		Handler:           s.handler(),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	server := s.http
	if s.direct != nil {
		go serve(server, s.direct)
	}
	if s.tunnel != nil {
		go serve(server, s.tunnel)
	}
	return nil
}

func serve(server *http.Server, listener net.Listener) {
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		xerrors.LogError(context.Background(), "API listener stopped unexpectedly")
	}
}

func (s *Server) Close() error {
	if s.cancel != nil {
		s.cancel()
	}
	var errs []error
	if s.http != nil {
		errs = append(errs, s.http.Close())
	}
	if s.direct != nil {
		if err := s.direct.Close(); !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		s.direct = nil
	}
	if s.tunnel != nil {
		manager := s.instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
		errs = append(errs, manager.RemoveHandler(context.Background(), s.tunnel.Tag()))
		s.tunnel = nil
	}
	return errors.Join(errs...)
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	if s.config.Token == "" {
		return next
	}
	expected := sha256.Sum256([]byte(s.config.Token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, valid := strings.Cut(r.Header.Get("Authorization"), " ")
		if !valid || !strings.EqualFold(scheme, "Bearer") {
			token = ""
		}
		if token == "" && strings.HasPrefix(r.URL.Path, "/v1/ws/") && r.Header.Get("Authorization") == "" && websocket.IsWebSocketUpgrade(r) {
			token = r.URL.Query().Get("token")
		}
		actual := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(expected[:], actual[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, http.StatusUnauthorized, "unauthorized", "a valid bearer token is required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func init() {
	common.Must(common.RegisterConfig((*config.Config)(nil), func(ctx context.Context, value interface{}) (interface{}, error) {
		cfg := value.(*config.Config)
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
		return &Server{instance: core.MustFromContext(ctx), config: *cfg}, nil
	}))
}
