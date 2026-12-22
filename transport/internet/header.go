package internet

import (
	"context"
	"net"
	"reflect"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	httpheader "github.com/xtls/xray-core/transport/internet/headers/http"
	"github.com/xtls/xray-core/transport/internet/headers/noop"
)

type PacketHeader interface {
	Size() int32
	Serialize([]byte)
}

type ConnectionAuthenticator interface {
	Client(net.Conn) net.Conn
	Server(net.Conn) net.Conn
}

// HeaderCreator builds a header from a typed config value.
type HeaderCreator[T any] struct {
	Build func(any) (T, error)
}

// PacketHeaders maps config types to packet header creators.
// Update it before using headers.
var PacketHeaders = map[reflect.Type]HeaderCreator[PacketHeader]{
	reflect.TypeOf((*noop.Config)(nil)): {
		Build: func(any) (PacketHeader, error) { return noop.NoOpHeader{}, nil },
	},
}

// Headers maps config types to connection header creators.
// Update it before using headers.
var Headers = map[reflect.Type]HeaderCreator[ConnectionAuthenticator]{
	reflect.TypeOf((*httpheader.Config)(nil)): {
		Build: func(config any) (ConnectionAuthenticator, error) {
			return httpheader.NewAuthenticator(context.Background(), config.(*httpheader.Config))
		},
	},
	reflect.TypeOf((*noop.ConnectionConfig)(nil)): {
		Build: func(any) (ConnectionAuthenticator, error) { return noop.NoOpConnectionHeader{}, nil },
	},
}

func createHeader[T any](settings any, creators map[reflect.Type]HeaderCreator[T], kind string) (T, error) {
	var zero T
	if settings == nil {
		return zero, errors.New("missing ", kind, " configuration")
	}
	typ := reflect.TypeOf(settings)
	creator, ok := creators[typ]
	if !ok {
		return zero, errors.New("unsupported ", kind, " configuration: ", typ)
	}
	return creator.Build(settings)
}

// CreatePacketHeader builds a packet header from a typed config value.
func CreatePacketHeader(config any) (PacketHeader, error) {
	return createHeader(config, PacketHeaders, "packet header")
}

// CreateHeader builds a connection authenticator from a typed config value.
func CreateHeader(config any) (ConnectionAuthenticator, error) {
	return createHeader(config, Headers, "connection header")
}

// CreateConnectionAuthenticator builds a connection authenticator from a typed config value.
func CreateConnectionAuthenticator(config any) (ConnectionAuthenticator, error) {
	return createHeader(config, Headers, "connection header")
}

func IsValidHTTPHost(request string, config string) bool {
	r := strings.ToLower(request)
	c := strings.ToLower(config)
	if strings.Contains(r, ":") {
		h, _, _ := net.SplitHostPort(r)
		return h == c
	}
	return r == c
}
