package api

import (
	"errors"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/routing"

	"github.com/xtls/xray-core/app/proxyman"
	inboundapp "github.com/xtls/xray-core/app/proxyman/inbound"
	outboundapp "github.com/xtls/xray-core/app/proxyman/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
)

func (s *Server) registerHandlers(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/inbounds", s.listInbounds)
	mux.HandleFunc("GET /v1/inbounds/{tag}", s.getInbound)
	mux.HandleFunc("POST /v1/inbounds", s.writeInbound)
	mux.HandleFunc("PUT /v1/inbounds/{tag}", s.writeInbound)
	mux.HandleFunc("DELETE /v1/inbounds/{tag}", s.deleteInbound)
	mux.HandleFunc("GET /v1/outbounds", s.listOutbounds)
	mux.HandleFunc("GET /v1/outbounds/{tag}", s.getOutbound)
	mux.HandleFunc("POST /v1/outbounds", s.writeOutbound)
	mux.HandleFunc("PUT /v1/outbounds/{tag}", s.writeOutbound)
	mux.HandleFunc("DELETE /v1/outbounds/{tag}", s.deleteOutbound)
	mux.HandleFunc("GET /v1/router/default-outbound", s.getDefaultOutbound)
	mux.HandleFunc("PUT /v1/router/default-outbound", s.setDefaultOutbound)
}

func (s *Server) inbounds(w http.ResponseWriter) inbound.Manager {
	m, _ := s.instance.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if m == nil {
		missing(w, "inbound manager is unavailable")
	}
	return m
}

func (s *Server) outbounds(w http.ResponseWriter) *outboundapp.Manager {
	m, _ := s.instance.GetFeature(outbound.ManagerType()).(*outboundapp.Manager)
	if m == nil {
		missing(w, "outbound manager is unavailable")
	}
	return m
}

type inboundSummary struct {
	Tag         string            `json:"tag"`
	Protocol    string            `json:"protocol"`
	Listen      string            `json:"listen,omitempty"`
	Ports       []*xnet.PortRange `json:"ports,omitempty"`
	UserManager bool              `json:"userManager"`
	UserCount   int64             `json:"userCount"`
}

func protocolName(settings interface{}) string {
	t := reflect.TypeOf(settings)
	if t == nil {
		return ""
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	pkg := t.PkgPath()
	pkg, ok := strings.CutPrefix(pkg, "github.com/xtls/xray-core/proxy/")
	if !ok {
		return ""
	}
	protocol, _, _ := strings.Cut(pkg, "/")
	switch protocol {
	case "shadowsocks_2022":
		return "shadowsocks"
	case "dokodemo":
		return "tunnel"
	default:
		return protocol
	}
}

func managedUsers(h inbound.Handler) proxy.UserManager {
	if wrapped, ok := h.(proxy.GetInbound); ok {
		manager, _ := wrapped.GetInbound().(proxy.UserManager)
		return manager
	}
	return nil
}

func summarizeInbound(r *http.Request, h inbound.Handler) inboundSummary {
	item := inboundSummary{Tag: h.Tag(), Protocol: protocolName(h.ProxySettings())}
	if rc, ok := h.ReceiverSettings().(*proxyman.ReceiverConfig); ok {
		item.Listen = "0.0.0.0"
		if rc.Listen != nil {
			item.Listen = rc.Listen.AsAddress().String()
		}
		if rc.PortList != nil {
			item.Ports = rc.PortList.Range
		}
	}
	if m := managedUsers(h); m != nil {
		item.UserManager = true
		item.UserCount = m.GetUsersCount(r.Context())
	}
	return item
}

func (s *Server) listInbounds(w http.ResponseWriter, r *http.Request) {
	s.inboundMu.RLock()
	defer s.inboundMu.RUnlock()
	if m := s.inbounds(w); m != nil {
		items := make([]inboundSummary, 0)
		for _, h := range m.ListHandlers(r.Context()) {
			items = append(items, summarizeInbound(r, h))
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].Tag < items[j].Tag })
		respond(w, http.StatusOK, items)
	}
}

func (s *Server) getInbound(w http.ResponseWriter, r *http.Request) {
	s.inboundMu.RLock()
	defer s.inboundMu.RUnlock()
	if m := s.inbounds(w); m != nil {
		h, err := m.GetHandler(r.Context(), r.PathValue("tag"))
		if err != nil {
			missing(w, "inbound handler not found")
			return
		}
		respond(w, http.StatusOK, summarizeInbound(r, h))
	}
}

func changeTag(w http.ResponseWriter, r *http.Request, tag *string) bool {
	if pathTag := r.PathValue("tag"); pathTag != "" {
		if *tag != "" && *tag != pathTag {
			invalid(w, "body tag must match the path tag")
			return false
		}
		*tag = pathTag
	}
	if strings.TrimSpace(*tag) == "" {
		invalid(w, "tag is required")
		return false
	}
	return true
}

func (s *Server) writeInbound(w http.ResponseWriter, r *http.Request) {
	var config conf.InboundDetourConfig
	if !decode(w, r, &config) || !changeTag(w, r, &config.Tag) {
		return
	}
	m := s.inbounds(w)
	if m == nil {
		return
	}
	s.inboundMu.Lock()
	defer s.inboundMu.Unlock()
	old, _ := m.GetHandler(r.Context(), config.Tag)
	if r.Method == http.MethodPost && old != nil {
		conflict(w, "inbound tag already exists")
		return
	}
	if r.Method == http.MethodPut && old == nil {
		missing(w, "inbound handler not found")
		return
	}
	built, err := config.Build()
	if err != nil {
		invalid(w, "invalid inbound configuration")
		return
	}
	object, err := core.CreateObject(s.instance, built)
	if err != nil {
		handlerError(w, err, "inbound")
		return
	}
	next := object.(inbound.Handler)
	status := http.StatusCreated
	if old == nil {
		err = m.AddHandler(r.Context(), next)
		if errors.Is(err, inboundapp.ErrHandlerExists) {
			_ = next.Close()
		}
	} else {
		manager, ok := m.(*inboundapp.Manager)
		if !ok {
			_ = next.Close()
			unsupported(w, "the inbound manager cannot replace handlers")
			return
		}
		previous := &core.InboundHandlerConfig{Tag: old.Tag(), ReceiverSettings: old.ReceiverSettings(), ProxySettings: old.ProxySettings()}
		if users := managedUsers(old); users != nil {
			previous.ProxySettings = conf.WithInboundUsers(previous.ProxySettings, users.GetUsers(r.Context()))
		}
		err = manager.ReplaceHandler(r.Context(), next, func() (inbound.Handler, error) {
			value, err := core.CreateObject(s.instance, previous)
			if err != nil {
				return nil, err
			}
			return value.(inbound.Handler), nil
		})
		status = http.StatusOK
	}
	if err != nil {
		handlerError(w, err, "inbound")
		return
	}
	success(w, status)
}

func (s *Server) deleteInbound(w http.ResponseWriter, r *http.Request) {
	s.inboundMu.Lock()
	defer s.inboundMu.Unlock()
	if m := s.inbounds(w); m != nil {
		if err := m.RemoveHandler(r.Context(), r.PathValue("tag")); err != nil {
			missing(w, "inbound handler not found")
			return
		}
		success(w, http.StatusOK)
	}
}

type outboundSummary struct {
	Tag       string `json:"tag"`
	Protocol  string `json:"protocol"`
	IsDefault bool   `json:"isDefault"`
}

func (s *Server) listOutbounds(w http.ResponseWriter, r *http.Request) {
	if m := s.outbounds(w); m != nil {
		handlers, defaultHandler := m.SnapshotHandlers()
		items := make([]outboundSummary, 0, len(handlers))
		for _, h := range handlers {
			if !outbound.IsVirtual(h) {
				items = append(items, outboundSummary{h.Tag(), protocolName(h.ProxySettings()), h == defaultHandler})
			}
		}
		slices.SortStableFunc(items, func(a, b outboundSummary) int { return strings.Compare(a.Tag, b.Tag) })
		respond(w, http.StatusOK, items)
	}
}

func (s *Server) getOutbound(w http.ResponseWriter, r *http.Request) {
	if m := s.outbounds(w); m != nil {
		h, isDefault := m.LookupHandler(r.PathValue("tag"))
		if h == nil || outbound.IsVirtual(h) {
			missing(w, "outbound handler not found")
			return
		}
		respond(w, http.StatusOK, outboundSummary{h.Tag(), protocolName(h.ProxySettings()), isDefault})
	}
}

func (s *Server) writeOutbound(w http.ResponseWriter, r *http.Request) {
	var config conf.OutboundDetourConfig
	if !decode(w, r, &config) || !changeTag(w, r, &config.Tag) {
		return
	}

	m := s.outbounds(w)
	if m == nil {
		return
	}
	built, err := config.Build()
	if err != nil {
		invalid(w, "invalid outbound configuration")
		return
	}
	object, err := core.CreateObject(s.instance, built)
	if err != nil {
		handlerError(w, err, "outbound")
		return
	}
	h := object.(outbound.Handler)
	status := http.StatusCreated
	if r.Method == http.MethodPost {
		err = m.AddHandler(r.Context(), h)
	} else {
		err = m.ReplaceHandler(r.Context(), h)
		status = http.StatusOK
	}
	if err != nil {
		_ = h.Close()
		handlerError(w, err, "outbound")
		return
	}
	success(w, status)
}

func (s *Server) deleteOutbound(w http.ResponseWriter, r *http.Request) {
	if m := s.outbounds(w); m != nil {
		tag := r.PathValue("tag")
		if !isManagedOutbound(m.GetHandler(tag)) {
			missing(w, "outbound handler not found")
			return
		}
		if rt, ok := s.instance.GetFeature(routing.RouterType()).(*router.Router); ok {
			if ref := rt.OutboundReference(tag); ref != "" {
				conflict(w, ref)
				return
			}
		}
		if err := m.RemoveManagedHandler(r.Context(), tag); err != nil {
			var reference outboundapp.DialerProxyReference
			if errors.As(err, &reference) {
				conflict(w, reference.Error())
			} else {
				handlerError(w, err, "outbound")
			}
			return
		}
		success(w, http.StatusOK)
	}
}

func (s *Server) getDefaultOutbound(w http.ResponseWriter, r *http.Request) {
	if m := s.outbounds(w); m != nil {
		h := m.GetDefaultHandler()
		if h == nil || outbound.IsVirtual(h) {
			missing(w, "default outbound not found")
			return
		}
		respond(w, http.StatusOK, fields{"tag": h.Tag()})
	}
}

func (s *Server) setDefaultOutbound(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tag string `json:"tag"`
	}
	if !decode(w, r, &body) || !changeTag(w, r, &body.Tag) {
		return
	}
	if m := s.outbounds(w); m != nil {
		if err := m.SetDefaultHandler(body.Tag); err != nil {
			var reference outboundapp.DialerProxyReference
			if errors.As(err, &reference) {
				conflict(w, reference.Error())
			} else {
				handlerError(w, err, "outbound")
			}
			return
		}
		success(w, http.StatusOK)
	}
}

func handlerError(w http.ResponseWriter, err error, kind string) {
	// Windows bind returns Winsock WSAEADDRINUSE, which differs from syscall.EADDRINUSE.
	const wsaAddrInUse = syscall.Errno(10048)

	switch {
	case errors.Is(err, inboundapp.ErrRestoreHandler):
		internal(w, "failed to restore previous inbound")
	case errors.Is(err, inboundapp.ErrHandlerNotFound), errors.Is(err, outboundapp.ErrHandlerNotFound):
		missing(w, kind+" handler not found")
	case errors.Is(err, inboundapp.ErrHandlerExists), errors.Is(err, outboundapp.ErrHandlerExists):
		conflict(w, kind+" tag already exists")
	case errors.Is(err, outboundapp.ErrDefaultHandler):
		conflict(w, "switch the default outbound before deleting it")
	case errors.Is(err, syscall.EADDRINUSE), runtime.GOOS == "windows" && errors.Is(err, wsaAddrInUse):
		conflict(w, "listen address is already in use")
	default:
		invalid(w, "failed to initialize "+kind+" handler")
	}
}

func isManagedOutbound(h outbound.Handler) bool {
	return h != nil && !outbound.IsVirtual(h)
}
