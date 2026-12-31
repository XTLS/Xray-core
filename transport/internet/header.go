package internet

import (
	"context"
	"net"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/serial"
	httpheader "github.com/xtls/xray-core/transport/internet/headers/http"
	"github.com/xtls/xray-core/transport/internet/headers/noop"
	"google.golang.org/protobuf/proto"
)

type PacketHeader interface {
	Size() int32
	Serialize([]byte)
}

type ConnectionAuthenticator interface {
	Client(net.Conn) net.Conn
	Server(net.Conn) net.Conn
}

// HeaderCreator supplies a fresh protobuf config and builds a header from it.
type HeaderCreator[T any] struct {
	NewConfig func() proto.Message
	Build     func(proto.Message) (T, error)
}

// PacketHeaders maps protobuf message names to packet header creators.
// Update it before using headers.
var PacketHeaders = map[string]HeaderCreator[PacketHeader]{
	serial.GetMessageType((*noop.Config)(nil)): {
		NewConfig: func() proto.Message { return new(noop.Config) },
		Build:     func(proto.Message) (PacketHeader, error) { return noop.NoOpHeader{}, nil },
	},
}

// Headers maps protobuf message names to connection header creators.
// Update it before using headers.
var Headers = map[string]HeaderCreator[ConnectionAuthenticator]{
	serial.GetMessageType((*httpheader.Config)(nil)): {
		NewConfig: func() proto.Message { return new(httpheader.Config) },
		Build: func(config proto.Message) (ConnectionAuthenticator, error) {
			return httpheader.NewAuthenticator(context.Background(), config.(*httpheader.Config))
		},
	},
	serial.GetMessageType((*noop.ConnectionConfig)(nil)): {
		NewConfig: func() proto.Message { return new(noop.ConnectionConfig) },
		Build:     func(proto.Message) (ConnectionAuthenticator, error) { return noop.NoOpConnectionHeader{}, nil },
	},
}

func createHeader[T any](settings any, creators map[string]HeaderCreator[T], kind string) (T, error) {
	var zero T
	var name string
	var config proto.Message
	message, serialized := settings.(*serial.TypedMessage)
	if serialized {
		if message == nil {
			return zero, errors.New("missing ", kind, " configuration")
		}
		name = message.Type
	} else {
		var ok bool
		config, ok = settings.(proto.Message)
		if !ok {
			return zero, errors.New("invalid ", kind, " configuration")
		}
		name = serial.GetMessageType(config)
	}

	creator, ok := creators[name]
	if !ok {
		return zero, errors.New("unsupported ", kind, " configuration: ", name)
	}
	if serialized {
		config = creator.NewConfig()
		if err := proto.Unmarshal(message.Value, config); err != nil {
			return zero, errors.New("failed to decode ", kind, " configuration: ", name).Base(err)
		}
	}
	return creator.Build(config)
}

// CreatePacketHeader builds a packet header from typed settings or a decoded protobuf config.
func CreatePacketHeader(config any) (PacketHeader, error) {
	return createHeader(config, PacketHeaders, "packet header")
}

// CreateHeader builds a connection authenticator from its typed protobuf settings.
func CreateHeader(config *serial.TypedMessage) (ConnectionAuthenticator, error) {
	return createHeader(config, Headers, "connection header")
}

// CreateConnectionAuthenticator builds a connection authenticator from typed settings or a decoded protobuf config.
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
