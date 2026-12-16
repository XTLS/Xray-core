package trojan

import (
	"context"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/utils"
)

// Validator stores valid trojan users.
type Validator struct {
	ctx context.Context
	// Considering email's usage here, map + sync.Mutex/RWMutex may have better performance.
	email utils.TypedSyncMap[string, *protocol.MemoryUser]
	users utils.TypedSyncMap[string, *protocol.MemoryUser]
}

func NewValidator(ctx context.Context) *Validator {
	return &Validator{ctx: ctx}
}

// Add a trojan user, Email must be empty or unique.
func (v *Validator) Add(u *protocol.MemoryUser) error {
	a := u.Account.(*MemoryAccount)
	a.Ctx, a.Cancel = context.WithCancel(v.ctx)
	if u.Email != "" {
		_, loaded := v.email.LoadOrStore(strings.ToLower(u.Email), u)
		if loaded {
			return errors.New("User ", u.Email, " already exists.")
		}
	}
	v.users.Store(hexString(a.Key), u)
	return nil
}

// Del a trojan user with a non-empty Email.
func (v *Validator) Del(e string) error {
	if e == "" {
		return errors.New("Email must not be empty.")
	}
	le := strings.ToLower(e)
	u, _ := v.email.Load(le)
	if u == nil {
		return errors.New("User ", e, " not found.")
	}
	v.email.Delete(le)
	a := u.Account.(*MemoryAccount)
	v.users.Delete(hexString(a.Key))
	a.Cancel()
	return nil
}

// Get a trojan user with hashed key, nil if user doesn't exist.
func (v *Validator) Get(hash string) *protocol.MemoryUser {
	u, _ := v.users.Load(hash)
	return u
}

// Get a trojan user with hashed key, nil if user doesn't exist.
func (v *Validator) GetByEmail(email string) *protocol.MemoryUser {
	u, _ := v.email.Load(strings.ToLower(email))
	return u
}

// Get all users
func (v *Validator) GetAll() []*protocol.MemoryUser {
	u := make([]*protocol.MemoryUser, 0, 100)
	v.email.Range(func(key string, value *protocol.MemoryUser) bool {
		u = append(u, value)
		return true
	})
	return u
}

// Get users count
func (v *Validator) GetCount() int64 {
	var c int64 = 0
	v.email.Range(func(key string, value *protocol.MemoryUser) bool {
		c++
		return true
	})
	return c
}
