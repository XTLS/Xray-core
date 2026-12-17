package account

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

func (a *Account) AsAccount() (protocol.Account, error) {
	var VR net.Port
	if id, err := uuid.Parse(a.Auth); err == nil {
		VR = net.PortFromBytes(id[6:8])
	}
	return &MemoryAccount{
		Auth: a.Auth,
		VR:   VR,
	}, nil
}

type MemoryAccount struct {
	Auth  string
	VR    net.Port
	grant *grant
}

// A grant belongs to one enrollment. Route-specific account copies share its
// lifetime. Re-adding an identical credential must not revive an old stream.
type grant struct {
	revoked  atomic.Bool
	sessions map[*session]struct{} // protected by Validator.mu
}

type session struct{ stop func() }

func (a *MemoryAccount) IsCurrent() bool {
	return a != nil && a.grant != nil && !a.grant.revoked.Load()
}

func (a *MemoryAccount) Equals(other protocol.Account) bool {
	if b, ok := other.(*MemoryAccount); ok {
		return a.Auth == b.Auth
	}
	return false
}

func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{
		Auth: a.Auth,
	}
}

type Validator struct {
	byEmail sync.Map
	users   sync.Map
	ids     sync.Map
	mu      sync.Mutex
}

func NewValidator() *Validator {
	return &Validator{}
}

func (v *Validator) Add(user *protocol.MemoryUser) error {
	if user == nil {
		return errors.New("missing hysteria user")
	}
	creds, ok := user.Account.(*MemoryAccount)
	if !ok || creds == nil || creds.Auth == "" {
		return errors.New("missing hysteria credential")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if user.Email != "" && v.GetByEmail(user.Email) != nil {
		return errors.New("duplicate hysteria user")
	}
	if v.Get(creds.Auth) != nil {
		return errors.New("duplicate hysteria credential")
	}
	stored, account := *user, *creds
	account.grant = &grant{}
	stored.Account = &account
	if stored.Email != "" {
		v.byEmail.Store(stored.Email, &stored)
	}
	v.users.Store(account.Auth, &stored)
	if id, err := uuid.Parse(account.Auth); err == nil {
		id[6], id[7] = 0, 0
		v.ids.Store(id, &stored)
	}
	return nil
}

// Attach publishes the close callback under the same lock as lookup and
// deletion. Only an authenticated QUIC connection owns a registration.
func (v *Validator) Attach(auth string, stop func()) (*protocol.MemoryUser, func()) {
	if stop == nil {
		return nil, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	user := v.Get(auth)
	if user == nil {
		return nil, nil
	}
	g := user.Account.(*MemoryAccount).grant
	if g.sessions == nil {
		g.sessions = make(map[*session]struct{})
	}
	item := &session{stop: stop}
	g.sessions[item] = struct{}{}
	return user, func() {
		v.mu.Lock()
		delete(g.sessions, item)
		v.mu.Unlock()
	}
}

func (v *Validator) DelByEmail(email string) error {
	v.mu.Lock()
	user := v.GetByEmail(email)
	if user == nil {
		v.mu.Unlock()
		return nil
	}
	creds := user.Account.(*MemoryAccount)
	g := creds.grant
	g.revoked.Store(true)
	v.byEmail.Delete(email)
	v.users.Delete(creds.Auth)
	if id, err := uuid.Parse(creds.Auth); err == nil {
		id[6], id[7] = 0, 0
		v.ids.Delete(id)
	}
	pending := g.sessions
	g.sessions = nil
	v.mu.Unlock()
	// QUIC shutdown may synchronously trigger cleanup. Never hold mu here.
	for item := range pending {
		item.stop()
	}
	return nil
}

func (v *Validator) Get(auth string) (user *protocol.MemoryUser) {
	if id, err := uuid.Parse(auth); err == nil {
		if user = v.GetByID(id); user != nil {
			VR := net.PortFromBytes(id[6:8])
			if user.Account.(*MemoryAccount).VR != VR {
				user = &protocol.MemoryUser{
					Email: user.Email,
					Level: user.Level,
					Account: &MemoryAccount{
						Auth:  auth,
						grant: user.Account.(*MemoryAccount).grant,
						VR:    VR,
					},
				}
			}
		}
		return
	}
	if value, ok := v.users.Load(auth); ok {
		user = value.(*protocol.MemoryUser)
	}
	return
}

func (v *Validator) GetByID(id uuid.UUID) (user *protocol.MemoryUser) {
	id[6] = 0
	id[7] = 0
	if value, ok := v.ids.Load(id); ok {
		user = value.(*protocol.MemoryUser)
	}
	return
}

func (v *Validator) GetByEmail(email string) (user *protocol.MemoryUser) {
	if email != "" {
		if entry, ok := v.byEmail.Load(email); ok {
			return entry.(*protocol.MemoryUser)
		}
		return nil
	}
	v.users.Range(func(key, value any) bool {
		if value.(*protocol.MemoryUser).Email == email {
			user = value.(*protocol.MemoryUser)
			return false
		}
		return true
	})
	return
}

func (v *Validator) GetAll() (users []*protocol.MemoryUser) {
	v.users.Range(func(key, value any) bool {
		users = append(users, value.(*protocol.MemoryUser))
		return true
	})
	return
}

func (v *Validator) GetCount() (count int64) {
	v.users.Range(func(key, value any) bool {
		count++
		return true
	})
	return
}

func (v *Validator) NotEmpty() (not_empty bool) {
	v.users.Range(func(key, value any) bool {
		not_empty = true
		return false
	})
	return
}
