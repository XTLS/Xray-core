package custom

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *TCPConfig) WrapConnClient(_ context.Context, conn net.Conn, dest *net.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	return NewConnClientTCP(c, conn)
}

func (c *TCPConfig) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return NewConnServerTCP(c, conn)
}

func (c *UDPConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClientUDP(c, conn)
}

func (c *UDPConfig) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServerUDP(c, conn)
}

func (c *UDPStandaloneConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClientUDPStandalone(c, conn)
}

func (c *UDPStandaloneConfig) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServerUDPStandalone(c, conn)
}

type Expr struct {
	Op   string     `json:"op,omitempty"`
	Args []*ExprArg `json:"args,omitempty"`
}

func (x *Expr) GetOp() string {
	if x != nil {
		return x.Op
	}
	return ""
}

func (x *Expr) GetArgs() []*ExprArg {
	if x != nil {
		return x.Args
	}
	return nil
}

type ExprArg struct {
	Value isExprArg_Value `json:"value,omitempty"`
}

func (x *ExprArg) GetValue() isExprArg_Value {
	if x != nil {
		return x.Value
	}
	return nil
}

type isExprArg_Value interface {
	isExprArg_Value()
}

type ExprArg_Bytes struct {
	Bytes []byte `json:"bytes,omitempty"`
}

type ExprArg_U64 struct {
	U64 uint64 `json:"u64,omitempty"`
}

type ExprArg_Var struct {
	Var string `json:"var,omitempty"`
}

type ExprArg_Metadata struct {
	Metadata string `json:"metadata,omitempty"`
}

type ExprArg_Expr struct {
	Expr *Expr `json:"expr,omitempty"`
}

func (*ExprArg_Bytes) isExprArg_Value() {}

func (*ExprArg_U64) isExprArg_Value() {}

func (*ExprArg_Var) isExprArg_Value() {}

func (*ExprArg_Metadata) isExprArg_Value() {}

func (*ExprArg_Expr) isExprArg_Value() {}

type TCPItem struct {
	DelayMin int64  `json:"delayMin,omitempty"`
	DelayMax int64  `json:"delayMax,omitempty"`
	Rand     int32  `json:"rand,omitempty"`
	RandMin  int32  `json:"randMin,omitempty"`
	RandMax  int32  `json:"randMax,omitempty"`
	Packet   []byte `json:"packet,omitempty"`
	Save     string `json:"save,omitempty"`
	Var      string `json:"var,omitempty"`
	Expr     *Expr  `json:"expr,omitempty"`
}

type TCPSequence struct {
	Sequence []*TCPItem `json:"sequence,omitempty"`
}

type TCPConfig struct {
	Clients []*TCPSequence `json:"clients,omitempty"`
	Servers []*TCPSequence `json:"servers,omitempty"`
	Errors  []*TCPSequence `json:"errors,omitempty"`
}

type UDPItem struct {
	Rand    int32  `json:"rand,omitempty"`
	RandMin int32  `json:"randMin,omitempty"`
	RandMax int32  `json:"randMax,omitempty"`
	Packet  []byte `json:"packet,omitempty"`
	Save    string `json:"save,omitempty"`
	Var     string `json:"var,omitempty"`
	Expr    *Expr  `json:"expr,omitempty"`
}

type UDPConfig struct {
	Client []*UDPItem `json:"client,omitempty"`
	Server []*UDPItem `json:"server,omitempty"`
}

type UDPStandaloneConfig struct {
	Client []*UDPItem `json:"client,omitempty"`
	Server []*UDPItem `json:"server,omitempty"`
}
