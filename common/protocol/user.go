package protocol

import (
	stderrors "errors"
	"reflect"

	"github.com/xtls/xray-core/common/errors"
)

var (
	ErrUserExists   = stderrors.New("user email or credential already exists")
	ErrUserNotFound = stderrors.New("user not found")
)

// User is a generic user for all protocols.
type User struct {
	Level uint32 `json:"level,omitempty"`
	Email string `json:"email,omitempty"`
	// Account holds the protocol-specific account configuration.
	Account interface{} `json:"account,omitempty"`
}

func (x *User) GetAccount() interface{} {
	if x != nil {
		return x.Account
	}
	return nil
}

func (u *User) GetTypedAccount() (Account, error) {
	if u.GetAccount() == nil {
		return nil, errors.New("Account is missing")
	}

	if asAccount, ok := u.Account.(AsAccount); ok {
		return asAccount.AsAccount()
	}
	if account, ok := u.Account.(Account); ok {
		return account, nil
	}
	return nil, errors.New("Unknown account type: ", reflect.TypeOf(u.Account))
}

func (u *User) ToMemoryUser() (*MemoryUser, error) {
	account, err := u.GetTypedAccount()
	if err != nil {
		return nil, err
	}
	return &MemoryUser{
		Account: account,
		Email:   u.Email,
		Level:   u.Level,
	}, nil
}

// MemoryUser is a parsed form of User, to reduce number of parsing of Account.
type MemoryUser struct {
	// Account is the parsed account of the protocol.
	Account Account
	Email   string
	Level   uint32
}
