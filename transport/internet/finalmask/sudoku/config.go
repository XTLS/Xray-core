package sudoku

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// Sudoku in finalmask mode is a pure appearance transform with no standalone handshake.
// TCP always keeps classic sudoku on uplink and uses packed downlink optimization on server writes.
func (c *Config) WrapConnClient(conn net.Conn, dest *net.Destination, dialer *finalmask.Dialer) (net.Conn, error) {
	return newPackedDirectionalConn(conn, c, true)
}

func (c *Config) WrapConnServer(conn net.Conn) (net.Conn, error) {
	return newPackedDirectionalConn(conn, c, false)
}

func newPackedDirectionalConn(raw net.Conn, config *Config, readPacked bool) (net.Conn, error) {
	pureReader, pureWriter, err := newPureReaderWriter(raw, config)
	if err != nil {
		return nil, err
	}
	packedReader, packedWriter, err := newPackedReaderWriter(raw, config)
	if err != nil {
		return nil, err
	}

	reader, writer := pureReader, pureWriter
	if readPacked {
		reader = packedReader
	} else {
		writer = packedWriter
	}

	return newWrappedConn(raw, reader, writer), nil
}

func (c *Config) WrapPacketConnClient(conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewUDPConn(conn, c)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
	return NewUDPConn(conn, c)
}

type Config struct {
	Password     string   `json:"password,omitempty"`
	Ascii        string   `json:"ascii,omitempty"`
	CustomTable  string   `json:"customTable,omitempty"`
	PaddingMin   uint32   `json:"paddingMin,omitempty"`
	PaddingMax   uint32   `json:"paddingMax,omitempty"`
	CustomTables []string `json:"customTables,omitempty"`
}

func (x *Config) GetPassword() string {
	if x != nil {
		return x.Password
	}
	return ""
}

func (x *Config) GetAscii() string {
	if x != nil {
		return x.Ascii
	}
	return ""
}

func (x *Config) GetCustomTable() string {
	if x != nil {
		return x.CustomTable
	}
	return ""
}

func (x *Config) GetPaddingMin() uint32 {
	if x != nil {
		return x.PaddingMin
	}
	return 0
}

func (x *Config) GetPaddingMax() uint32 {
	if x != nil {
		return x.PaddingMax
	}
	return 0
}

func (x *Config) GetCustomTables() []string {
	if x != nil {
		return x.CustomTables
	}
	return nil
}
