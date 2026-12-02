package trojan

import (
	"context"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/protocol"
)

// Validator stores valid trojan users.
type Validator struct {
	ctx   context.Context
	mu    sync.RWMutex
	email map[string]*protocol.MemoryUser
	users map[string]*protocol.MemoryUser
}

func NewValidator(ctx context.Context) *Validator {
	return &Validator{ctx: ctx}
}

func userKey(user *protocol.MemoryUser) string {
	account := user.Account.(*MemoryAccount)
	return hexString(account.Key)
}

func (v *Validator) Add(u *protocol.MemoryUser) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	email := strings.ToLower(u.Email)
	key := userKey(u)
	if (email != "" && v.email[email] != nil) || v.users[key] != nil {
		return protocol.ErrUserExists
	}
	if v.users == nil {
		v.users = make(map[string]*protocol.MemoryUser)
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

func (v *Validator) Del(email string) error {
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
func (v *Validator) Replace(email string, next *protocol.MemoryUser) (*protocol.MemoryUser, error) {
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
func (v *Validator) Get(hash string) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.users[hash]
}

func (v *Validator) GetByEmail(email string) *protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.email[strings.ToLower(email)]
}

func (v *Validator) GetAll() []*protocol.MemoryUser {
	v.mu.RLock()
	defer v.mu.RUnlock()
	result := make([]*protocol.MemoryUser, 0, len(v.users))
	for _, user := range v.users {
		result = append(result, user)
	}
	return result
}

func (v *Validator) GetCount() int64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return int64(len(v.users))
}
