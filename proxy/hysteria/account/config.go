package account

import (
	"context"
	"sync"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/utils"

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

func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{
		Auth: a.Auth,
	}
}

type Validator struct {
	ctx   context.Context
	users utils.TypedSyncMap[string, *protocol.MemoryUser]
	ids   utils.TypedSyncMap[uuid.UUID, *protocol.MemoryUser]
	mu    sync.Mutex
}

func NewValidator(ctx context.Context) *Validator {
	return &Validator{ctx: ctx}
}

func (v *Validator) Add(user *protocol.MemoryUser) (err error) {
	v.mu.Lock()
	a := user.Account.(*MemoryAccount)
	a.Ctx, a.Cancel = context.WithCancel(v.ctx)
	v.users.Store(a.Auth, user)
	if id, err := uuid.Parse(a.Auth); err == nil {
		id[6] = 0
		id[7] = 0
		v.ids.Store(id, user)
	}
	v.mu.Unlock()
	return
}

func (v *Validator) DelByEmail(email string) (err error) {
	v.mu.Lock()
	if user := v.GetByEmail(email); user != nil {
		a := user.Account.(*MemoryAccount)
		auth := a.Auth
		v.users.Delete(auth)
		if id, err := uuid.Parse(auth); err == nil {
			id[6] = 0
			id[7] = 0
			v.ids.Delete(id)
		}
		a.Cancel()
	}
	v.mu.Unlock()
	return
}

func (v *Validator) Get(auth string) (user *protocol.MemoryUser) {
	if id, err := uuid.Parse(auth); err == nil {
		if user = v.GetByID(id); user != nil {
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

func (v *Validator) GetByID(id uuid.UUID) (user *protocol.MemoryUser) {
	id[6] = 0
	id[7] = 0
	if value, ok := v.ids.Load(id); ok {
		user = value
	}
	return
}

func (v *Validator) GetByEmail(email string) (user *protocol.MemoryUser) {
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
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		users = append(users, value)
		return true
	})
	return
}

func (v *Validator) GetCount() (count int64) {
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		count++
		return true
	})
	return
}

func (v *Validator) NotEmpty() (not_empty bool) {
	v.users.Range(func(key string, value *protocol.MemoryUser) bool {
		not_empty = true
		return false
	})
	return
}
