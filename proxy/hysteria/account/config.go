package account

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/utils"

	"github.com/google/uuid"
)

type Account struct {
	Auth string `json:"auth,omitempty"`
}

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
	Auth string
	VR   net.Port

	Ctx    context.Context
	Cancel context.CancelFunc
}

func (a *MemoryAccount) Equals(other protocol.Account) bool {
	if b, ok := other.(*MemoryAccount); ok {
		return a.Auth == b.Auth
	}
	return false
}

type Validator struct {
	ctx   context.Context
	users utils.TypedSyncMap[string, *protocol.MemoryUser]
	ids   utils.TypedSyncMap[uuid.UUID, *protocol.MemoryUser]
	mu    sync.RWMutex
}

func NewValidator(ctx context.Context) *Validator {
	return &Validator{ctx: ctx}
}

func authID(auth string) (uuid.UUID, error) {
	id, err := uuid.Parse(auth)
	id[6], id[7] = 0, 0
	return id, err
}

func (v *Validator) conflicts(user *protocol.MemoryUser, previous *protocol.MemoryUser) bool {
	auth := user.Account.(*MemoryAccount).Auth
	if existing, ok := v.users.Load(auth); ok && existing != previous {
		return true
	}
	if id, err := authID(auth); err == nil {
		if existing, ok := v.ids.Load(id); ok && existing != previous {
			return true
		}
	}
	return false
}

func (v *Validator) store(user *protocol.MemoryUser) {
	a := user.Account.(*MemoryAccount)
	if a.Ctx == nil {
		base := v.ctx
		if base == nil {
			base = context.Background()
		}
		a.Ctx, a.Cancel = context.WithCancel(base)
	}
	auth := a.Auth
	v.users.Store(auth, user)
	if id, err := authID(auth); err == nil {
		v.ids.Store(id, user)
	}
}

func (v *Validator) remove(user *protocol.MemoryUser) {
	a := user.Account.(*MemoryAccount)
	auth := a.Auth
	v.users.Delete(auth)
	if id, err := authID(auth); err == nil {
		v.ids.Delete(id)
	}
	if a.Cancel != nil {
		a.Cancel()
	}
}

func (v *Validator) Add(user *protocol.MemoryUser) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if (user.Email != "" && v.getByEmail(user.Email) != nil) || v.conflicts(user, nil) {
		return protocol.ErrUserExists
	}
	v.store(user)
	return nil
}

func (v *Validator) DelByEmail(email string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if user := v.getByEmail(email); user != nil {
		v.remove(user)
	}
	return nil
}

func (v *Validator) Replace(email string, user *protocol.MemoryUser) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	previous := v.getByEmail(email)
	if previous == nil {
		return protocol.ErrUserNotFound
	}
	if v.conflicts(user, previous) {
		return protocol.ErrUserExists
	}
	v.remove(previous)
	v.store(user)
	return nil
}

func (v *Validator) Get(auth string) (user *protocol.MemoryUser) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if id, err := uuid.Parse(auth); err == nil {
		if user = v.getByID(id); user != nil {
			VR := net.PortFromBytes(id[6:8])
			orig := user.Account.(*MemoryAccount)
			if orig.VR != VR {
				user = &protocol.MemoryUser{
					Email: user.Email,
					Level: user.Level,
					Account: &MemoryAccount{
						Auth:   auth,
						VR:     VR,
						Ctx:    orig.Ctx,
						Cancel: orig.Cancel,
					},
				}
			}
		}
		return
	}
	if value, ok := v.users.Load(auth); ok {
		user = value
	}
	return
}

func (v *Validator) GetByID(id uuid.UUID) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.getByID(id)
}

func (v *Validator) getByID(id uuid.UUID) (user *protocol.MemoryUser) {
	id[6] = 0
	id[7] = 0
	if value, ok := v.ids.Load(id); ok {
		user = value
	}
	return
}

func (v *Validator) GetByEmail(email string) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.getByEmail(email)
}

func (v *Validator) getByEmail(email string) (user *protocol.MemoryUser) {
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		if value.Email == email {
			user = value
			return false
		}
		return true
	})
	return
}

func (v *Validator) GetAll() (users []*protocol.MemoryUser) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		users = append(users, value)
		return true
	})
	return
}

func (v *Validator) GetCount() (count int64) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		count++
		return true
	})
	return
}

func (v *Validator) NotEmpty() (not_empty bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		not_empty = true
		return false
	})
	return
}
