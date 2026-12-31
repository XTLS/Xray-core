package websocket

import (
	"io"
	"net"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/common/websocket"
)

// connection is a WebSocket connection with a "virtual" remote address, which may come from X-Forwarded-For,
// and early data in front of what it reads.
type connection struct {
	*websocket.Conn
	reader     io.Reader
	remoteAddr net.Addr
	keepalive  *task.Periodic
}

func NewConnection(conn *websocket.Conn, remoteAddr net.Addr, extraReader io.Reader, heartbeatPeriod uint32) *connection {
	c := &connection{Conn: conn, reader: conn, remoteAddr: remoteAddr}
	if extraReader != nil {
		c.reader = io.MultiReader(extraReader, conn)
	}
	if heartbeatPeriod != 0 {
		c.keepalive = &task.Periodic{Execute: conn.Ping, Interval: time.Duration(heartbeatPeriod) * time.Second}
		c.keepalive.Start()
	}
	return c
}

func (c *connection) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}

func (c *connection) Close() error {
	common.CloseIfExists(c.keepalive)
	return c.Conn.Close()
}

func (c *connection) RemoteAddr() net.Addr {
	return c.remoteAddr
}
