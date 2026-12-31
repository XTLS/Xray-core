package kcp

import (
	"context"
	"io"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

var globalConv = uint32(dice.RollUint16())

func fetchInput(input io.Reader, reader PacketReader, conn *Connection) {
	cache := make(chan *buf.Buffer, 1024)
	go func() {
		for {
			payload := buf.New()
			if _, err := payload.ReadFrom(input); err != nil {
				payload.Release()
				close(cache)
				return
			}
			select {
			case cache <- payload:
			default:
				payload.Release()
			}
		}
	}()

	for payload := range cache {
		var segments []Segment
		if conn.fec != nil {
			segments = conn.decodeFEC(payload.Bytes())
		} else {
			segments = reader.Read(payload.Bytes())
		}
		payload.Release()
		if len(segments) > 0 {
			conn.Input(segments)
		}
	}
}

// DialKCP dials a new KCP connections to the specific destination.
func DialKCP(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	kcpSettings := streamSettings.ProtocolSettings.(*Config)
	opts, err := kcpSettings.fecOptions()
	if err != nil {
		return nil, err
	}
	dest.Network = net.Network_UDP
	errors.LogInfo(ctx, "dialing mKCP to ", dest)

	conn, err := streamSettings.FinalMask.DialUDP(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest: ", err).Base(err)
	}

	var session *Connection

	reader := &KCPPacketReader{}

	conv := uint16(atomic.AddUint32(&globalConv, 1))
	if opts != nil {
		session, err = startFEC(ctx, opts, conn, conv, kcpSettings)
		if err != nil {
			return nil, err
		}
	} else {
		session = NewConnection(ConnMetadata{
			LocalAddr:    conn.LocalAddr(),
			RemoteAddr:   conn.RemoteAddr(),
			Conversation: conv,
		}, conn, conn, kcpSettings)
	}

	go fetchInput(conn, reader, session)

	var iConn stat.Connection = session

	if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
		iConn = tls.Client(iConn, config.GetTLSConfig(tls.WithDestination(dest)))
	}

	return iConn, nil
}
