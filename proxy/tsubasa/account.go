package tsubasa

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/tsubasa/encoding"
	"github.com/xtls/xray-core/proxy/tsubasa/tunnel"
	"google.golang.org/protobuf/proto"
)

// AsAccount implements protocol.AsAccount. Deriving the key takes a while on purpose, which makes it expensive to
// guess passwords.
func (a *Account) AsAccount() (protocol.Account, error) {
	if a.Password == "" {
		return nil, errors.New("Tsubasa: empty password")
	}
	return &MemoryAccount{Password: a.Password, key: encoding.NewKey(a.Password)}, nil
}

// MemoryAccount is an account with the key derived from its password.
type MemoryAccount struct {
	Password string

	key *encoding.Key
}

// Equals implements protocol.Account.
func (a *MemoryAccount) Equals(other protocol.Account) bool {
	b, ok := other.(*MemoryAccount)
	return ok && a.Password == b.Password
}

// ToProto implements protocol.Account.
func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{Password: a.Password}
}

// users are the users of a server. They are identified by their passwords, and can have an email.
type users []*tunnel.User

func memoryUser(u *tunnel.User) *protocol.MemoryUser { return u.Data.(*protocol.MemoryUser) }

func (l users) byEmail(email string) *tunnel.User {
	for _, u := range l {
		if strings.EqualFold(memoryUser(u).Email, email) {
			return u
		}
	}
	return nil
}

// add returns the users including a new one.
func (l users) add(user *protocol.MemoryUser) (users, *tunnel.User, error) {
	account, ok := user.Account.(*MemoryAccount)
	if !ok {
		return nil, nil, errors.New("Tsubasa: not a Tsubasa account")
	}
	if user.Email != "" && l.byEmail(user.Email) != nil {
		return nil, nil, errors.New("Tsubasa: user ", user.Email, " already exists")
	}
	for _, u := range l {
		if account.Equals(memoryUser(u).Account) {
			return nil, nil, errors.New("Tsubasa: two users have the same password")
		}
	}
	added := &tunnel.User{Key: account.key, Data: user}
	return append(l, added), added, nil
}
