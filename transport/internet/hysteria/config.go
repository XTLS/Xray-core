package hysteria

import (
	"context"
	"math/rand"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/hysteria/account"
)

const (
	closeErrCodeOK            = 0x100 // HTTP3 ErrCodeNoError
	closeErrCodeProtocolError = 0x101 // HTTP3 ErrCodeGeneralProtocolError
	URLHost                   = "hysteria"
	URLPath                   = "/auth"
	RequestHeaderAuth         = "Hysteria-Auth"
	ResponseHeaderUDPEnabled  = "Hysteria-UDP"
	CommonHeaderCCRX          = "Hysteria-CC-RX"
	CommonHeaderPadding       = "Hysteria-Padding"
	StatusAuthOK              = 233
	FrameTypeTCPRequest       = 0x401
	MaxDatagramFrameSize      = 1200
	udpMessageChanSize        = 1024
	idleCleanupInterval       = 1 * time.Second
)

const (
	paddingChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

type padding struct {
	Min int
	Max int
}

func (p padding) String() string {
	n := p.Min + rand.Intn(p.Max-p.Min)
	bs := make([]byte, n)
	for i := range bs {
		bs[i] = paddingChars[rand.Intn(len(paddingChars))]
	}
	return string(bs)
}

var (
	AuthRequestPadding  = padding{Min: 256, Max: 2048}
	AuthResponsePadding = padding{Min: 256, Max: 2048}
	TcpRequestPadding   = padding{Min: 64, Max: 512}
	TcpResponsePadding  = padding{Min: 128, Max: 1024}
)

type datagramKey struct{}

func ContextWithDatagram(ctx context.Context, v bool) context.Context {
	return context.WithValue(ctx, datagramKey{}, v)
}

func DatagramFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(datagramKey{}).(bool)
	return v
}

type validatorKey struct{}

func ContextWithValidator(ctx context.Context, v *account.Validator) context.Context {
	return context.WithValue(ctx, validatorKey{}, v)
}

func ValidatorFromContext(ctx context.Context) *account.Validator {
	v, _ := ctx.Value(validatorKey{}).(*account.Validator)
	return v
}

type userKey struct{}

func ContextWithUser(ctx context.Context, user *protocol.MemoryUser) context.Context {
	return context.WithValue(ctx, userKey{}, user)
}

func UserFromContext(ctx context.Context) *protocol.MemoryUser {
	user, _ := ctx.Value(userKey{}).(*protocol.MemoryUser)
	return user
}

type status int

const (
	StatusNull status = iota
	StatusActive
	StatusInactive
)

// NewConfig returns a fresh configuration with transport defaults.
func NewConfig() interface{} {
	return &Config{
		UdpIdleTimeout: 60,
	}
}

type Config struct {
	Auth                 string            `json:"auth,omitempty"`
	UdpIdleTimeout       int64             `json:"udpIdleTimeout,omitempty"`
	MasqType             string            `json:"masqType,omitempty"`
	MasqFile             string            `json:"masqFile,omitempty"`
	MasqUrl              string            `json:"masqUrl,omitempty"`
	MasqUrlRewriteHost   bool              `json:"masqUrlRewriteHost,omitempty"`
	MasqUrlXForwarded    bool              `json:"masqUrlXForwarded,omitempty"`
	MasqUrlInsecure      bool              `json:"masqUrlInsecure,omitempty"`
	MasqString           string            `json:"masqString,omitempty"`
	MasqStringHeaders    map[string]string `json:"masqStringHeaders,omitempty"`
	MasqStringStatusCode int32             `json:"masqStringStatusCode,omitempty"`
}
