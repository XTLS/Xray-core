package core

import (
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/rawpacket"
	"github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/httpupgrade"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/kcp"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/raw"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/websocket"
	"github.com/xtls/xray-core/transport/internet/xdrive"
)

// Transports provides the built-in transport table shared with internet.Transports.
// Update entries before building transport configurations or starting connections.
var Transports = map[string]internet.Transport{
	"raw":            {NewConfig: func() interface{} { return new(raw.Config) }, NewDialer: internet.DialerFromFunc(raw.Dial), Listen: raw.ListenTCP},
	"websocket":      {NewConfig: func() interface{} { return new(websocket.Config) }, NewDialer: internet.DialerFromFunc(websocket.Dial), Listen: websocket.ListenWS},
	"httpupgrade":    {NewConfig: func() interface{} { return new(httpupgrade.Config) }, NewDialer: internet.DialerFromFunc(httpupgrade.Dial), Listen: httpupgrade.ListenHTTPUpgrade},
	"xhttp":          {NewConfig: func() interface{} { return new(splithttp.Config) }, NewDialer: splithttp.NewDialer, Listen: splithttp.ListenXH},
	"grpc":           {NewConfig: func() interface{} { return new(grpc.Config) }, NewDialer: grpc.NewDialer, Listen: grpc.Listen},
	kcp.ProtocolName: {NewConfig: kcp.NewConfig, NewDialer: internet.DialerFromFunc(kcp.DialKCP), Listen: kcp.ListenKCP},
	"hysteria":       {NewConfig: hysteria.NewConfig, NewDialer: hysteria.NewDialer, Listen: hysteria.Listen},
	"masque":         {NewConfig: masque.NewConfig, NewDialer: internet.DialerFromFunc(masque.Dial), Listen: masque.Listen},
	"rawpacket":      {NewConfig: func() interface{} { return new(rawpacket.Config) }, NewDialer: internet.DialerFromFunc(rawpacket.Dial), Listen: rawpacket.Listen},
	"xdrive":         {NewConfig: func() interface{} { return new(xdrive.Config) }, NewDialer: internet.DialerFromFunc(xdrive.Dial), Listen: xdrive.Serve},
}

func init() {
	internet.Transports = Transports
}
