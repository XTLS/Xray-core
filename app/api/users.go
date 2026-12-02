package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	inboundapp "github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
)

func (s *Server) registerUsers(mux *http.ServeMux) {
	const base = "/v1/inbounds/{tag}/users"
	mux.HandleFunc("GET "+base, s.listUsers)
	mux.HandleFunc("GET "+base+"/count", s.userCount)
	mux.HandleFunc("POST "+base, s.addUsers)
	mux.HandleFunc("PUT "+base+"/{email}", s.replaceUser)
	mux.HandleFunc("DELETE "+base+"/{email}", s.deleteUser)
	mux.HandleFunc("POST "+base+"/batch-delete", s.deleteUsers)
}

func (s *Server) userManager(w http.ResponseWriter, r *http.Request) (*inboundapp.AlwaysOnInboundHandler, proxy.UserManager) {
	m := s.inbounds(w)
	if m == nil {
		return nil, nil
	}
	h, err := m.GetHandler(r.Context(), r.PathValue("tag"))
	if err != nil {
		missing(w, "inbound handler not found")
		return nil, nil
	}
	users := managedUsers(h)
	if users == nil {
		unsupported(w, "inbound does not support user management")
	}
	return h, users
}

type userSummary struct {
	Email string `json:"email"`
	Level uint32 `json:"level"`
	Flow  string `json:"flow,omitempty"`
}

func summarizeUser(user *protocol.MemoryUser) userSummary {
	summary := userSummary{Email: user.Email, Level: user.Level}
	if account, ok := user.Account.(*vless.MemoryAccount); ok {
		summary.Flow = account.Flow
	}
	return summary
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	s.inboundMu.RLock()
	defer s.inboundMu.RUnlock()
	_, manager := s.userManager(w, r)
	if manager == nil {
		return
	}
	query := r.URL.Query()
	ctx := r.Context()
	if query.Has("email") {
		email := query.Get("email")
		if email == "" {
			invalid(w, "email is required")
			return
		}
		user := manager.GetUser(ctx, email)
		if user == nil {
			missing(w, "user not found")
			return
		}
		respond(w, http.StatusOK, summarizeUser(user))
		return
	}
	items := make([]userSummary, 0)
	keyword := strings.ToLower(query.Get("keyword"))
	for _, user := range manager.GetUsers(ctx) {
		if user != nil && strings.Contains(strings.ToLower(user.Email), keyword) {
			items = append(items, summarizeUser(user))
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Email < items[j].Email })
	respond(w, http.StatusOK, items)
}

func (s *Server) userCount(w http.ResponseWriter, r *http.Request) {
	s.inboundMu.RLock()
	defer s.inboundMu.RUnlock()
	if _, m := s.userManager(w, r); m != nil {
		respond(w, http.StatusOK, fields{"count": m.GetUsersCount(r.Context())})
	}
}

type userError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type batchFailure struct {
	Index int `json:"index"`
	userError
}

func batchUsers(w http.ResponseWriter, status, total int, apply func(int) *userError) {
	failures := make([]batchFailure, 0)
	for i := range total {
		if err := apply(i); err != nil {
			failures = append(failures, batchFailure{Index: i, userError: *err})
		}
	}
	if len(failures) == total {
		status = http.StatusOK
	}
	respond(w, status, fields{"succeeded": total - len(failures), "failures": failures})
}

func buildUser(settings interface{}, raw json.RawMessage) (*protocol.MemoryUser, *userError) {
	built, err := conf.BuildInboundUser(settings, raw)
	if err == nil {
		var user *protocol.MemoryUser
		user, err = built.ToMemoryUser()
		if err == nil && strings.TrimSpace(user.Email) != "" {
			return user, nil
		}
	}
	return nil, &userError{"invalid_request", "invalid user configuration"}
}

func (s *Server) addUsers(w http.ResponseWriter, r *http.Request) {
	var body json.RawMessage
	if !decode(w, r, &body) {
		return
	}
	var envelope struct {
		Users json.RawMessage `json:"users"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		invalid(w, "expected a user or a users array")
		return
	}
	var batch []json.RawMessage
	if envelope.Users != nil && (json.Unmarshal(envelope.Users, &batch) != nil || len(batch) == 0) {
		invalid(w, "users must be a nonempty array")
		return
	}
	s.inboundMu.Lock()
	defer s.inboundMu.Unlock()
	h, manager := s.userManager(w, r)
	if manager == nil {
		return
	}
	ctx := r.Context()
	add := func(raw json.RawMessage) *userError {
		user, err := buildUser(h.ProxySettings(), raw)
		if err != nil {
			return err
		}
		if manager.GetUser(ctx, user.Email) != nil {
			return &userError{"conflict", "user email or credential already exists"}
		}
		return userChangeError(manager.AddUser(ctx, user))
	}
	if batch != nil {
		batchUsers(w, http.StatusCreated, len(batch), func(i int) *userError { return add(batch[i]) })
		return
	}
	if err := add(body); err != nil {
		if err.Code == "conflict" {
			conflict(w, err.Message)
		} else {
			invalid(w, err.Message)
		}
		return
	}
	success(w, http.StatusCreated)
}

func userChangeError(err error) *userError {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, protocol.ErrUserExists):
		return &userError{"conflict", "user email or credential already exists"}
	case errors.Is(err, protocol.ErrUserNotFound):
		return &userError{"not_found", "user not found"}
	default:
		return &userError{"invalid_request", "inbound rejected the user configuration"}
	}
}

func (s *Server) replaceUser(w http.ResponseWriter, r *http.Request) {
	var body json.RawMessage
	if !decode(w, r, &body) {
		return
	}
	s.inboundMu.Lock()
	defer s.inboundMu.Unlock()
	h, manager := s.userManager(w, r)
	if manager == nil {
		return
	}
	ctx := r.Context()
	old := manager.GetUser(ctx, r.PathValue("email"))
	if old == nil {
		missing(w, "user not found")
		return
	}
	// The path is authoritative, just as it is for handler replacement.
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		invalid(w, "expected a user object")
		return
	}
	var identity struct{ Email string }
	if err := json.Unmarshal(body, &identity); err != nil || (identity.Email != "" && !strings.EqualFold(identity.Email, old.Email)) {
		invalid(w, "body email must match the path email")
		return
	}
	for field := range object {
		if strings.EqualFold(field, "email") {
			delete(object, field)
		}
	}
	object["email"], _ = json.Marshal(old.Email)
	body, _ = json.Marshal(object)
	next, err := buildUser(h.ProxySettings(), body)
	if err != nil {
		invalid(w, err.Message)
		return
	}
	replacer, ok := manager.(proxy.UserReplacer)
	if !ok {
		unsupported(w, "inbound does not support replacing users")
		return
	}
	if err := userChangeError(replacer.ReplaceUser(ctx, old.Email, next)); err != nil {
		switch err.Code {
		case "conflict":
			conflict(w, err.Message)
		case "not_found":
			missing(w, err.Message)
		default:
			invalid(w, err.Message)
		}
		return
	}
	success(w, http.StatusOK)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	s.inboundMu.Lock()
	defer s.inboundMu.Unlock()
	if _, manager := s.userManager(w, r); manager != nil {
		email := r.PathValue("email")
		if manager.GetUser(r.Context(), email) == nil {
			missing(w, "user not found")
		} else if err := manager.RemoveUser(r.Context(), email); err != nil {
			internal(w, "failed to remove user")
		} else {
			success(w, http.StatusOK)
		}
	}
}

func (s *Server) deleteUsers(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Emails []string `json:"emails"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Emails) == 0 {
		invalid(w, "emails must be a nonempty array")
		return
	}
	s.inboundMu.Lock()
	defer s.inboundMu.Unlock()
	if _, manager := s.userManager(w, r); manager != nil {
		batchUsers(w, http.StatusOK, len(body.Emails), func(i int) *userError {
			email := body.Emails[i]
			if strings.TrimSpace(email) == "" {
				return &userError{"invalid_request", "email is required"}
			}
			if manager.GetUser(r.Context(), email) == nil {
				return &userError{"not_found", "user not found"}
			}
			if err := manager.RemoveUser(r.Context(), email); err != nil {
				return &userError{"internal_error", "failed to remove user"}
			}
			return nil
		})
	}
}
