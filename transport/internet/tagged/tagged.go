package tagged

import (
	"context"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
)

type DialFunc func(ctx context.Context, dispatcher routing.Dispatcher, dest net.Destination, tag string) (net.Conn, error)

var Dialer DialFunc
