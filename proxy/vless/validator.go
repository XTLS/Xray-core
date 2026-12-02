package vless

import (
	"context"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
)

type Validator interface {
	Get(id uuid.UUID) *protocol.MemoryUser
	Add(u *protocol.MemoryUser) error
	Del(email string) error
	GetByEmail(email string) *protocol.MemoryUser
	GetAll() []*protocol.MemoryUser
	GetCount() int64
}

func ProcessUUID(id [16]byte) [16]byte {
	id[6] = 0
	id[7] = 0
	return id
}

// MemoryValidator stores valid VLESS users.
type MemoryValidator struct {
	ctx   context.Context
	mu    sync.RWMutex
	email map[string]*protocol.MemoryUser
	users map[[16]byte]*protocol.MemoryUser
}

func NewMemoryValidator(ctx context.Context) *MemoryValidator {
	return &MemoryValidator{ctx: ctx}
}

func userKey(user *protocol.MemoryUser) [16]byte {
	account := user.Account.(*MemoryAccount)
	return ProcessUUID(account.ID.UUID())
}

func (v *MemoryValidator) Add(u *protocol.MemoryUser) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	email := strings.ToLower(u.Email)
	key := userKey(u)
	if (email != "" && v.email[email] != nil) || v.users[key] != nil {
		return protocol.ErrUserExists
	}
	if v.users == nil {
		v.users = make(map[[16]byte]*protocol.MemoryUser)
		v.email = make(map[string]*protocol.MemoryUser)
	}
	a := u.Account.(*MemoryAccount)
	if a.Ctx == nil {
		base := v.ctx
		if base == nil {
			base = context.Background()
		}
		a.Ctx, a.Cancel = context.WithCancel(base)
	}
	v.users[key] = u
	if email != "" {
		v.email[email] = u
	}
	return nil
}

func (v *MemoryValidator) Del(email string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	email = strings.ToLower(email)
	user := v.email[email]
	if user == nil {
		return protocol.ErrUserNotFound
	}
	delete(v.email, email)
	delete(v.users, userKey(user))
	if a := user.Account.(*MemoryAccount); a.Cancel != nil {
		a.Cancel()
	}
	return nil
}

// Replace updates both indexes under the same lock used by authentication.
func (v *MemoryValidator) Replace(email string, next *protocol.MemoryUser) (*protocol.MemoryUser, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	email = strings.ToLower(email)
	previous := v.email[email]
	if previous == nil {
		return nil, protocol.ErrUserNotFound
	}
	oldKey, newKey := userKey(previous), userKey(next)
	if newKey != oldKey {
		if v.users[newKey] != nil {
			return nil, protocol.ErrUserExists
		}
		delete(v.users, oldKey)
	}
	if a := next.Account.(*MemoryAccount); a.Ctx == nil {
		base := v.ctx
		if base == nil {
			base = context.Background()
		}
		a.Ctx, a.Cancel = context.WithCancel(base)
	}
	v.users[newKey] = next
	v.email[email] = next
	if a := previous.Account.(*MemoryAccount); a.Cancel != nil {
		a.Cancel()
	}
	return previous, nil
}

// Get looks up the user by its authentication key.
func (v *MemoryValidator) Get(id uuid.UUID) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.users[ProcessUUID(id)]
}

func (v *MemoryValidator) GetByEmail(email string) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.email[strings.ToLower(email)]
}

func (v *MemoryValidator) GetAll() []*protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	result := make([]*protocol.MemoryUser, 0, len(v.users))
	for _, user := range v.users {
		result = append(result, user)
	}
	return result
}

func (v *MemoryValidator) GetCount() int64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return int64(len(v.users))
}
