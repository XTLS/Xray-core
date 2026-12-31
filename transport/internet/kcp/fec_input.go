package kcp

import (
	"context"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/kcp/fec"
)

func (c *Connection) decodeFEC(b []byte) []Segment {
	segments, err := c.fec.read(b)
	if err == fec.ErrCodecMismatch || err == fec.ErrConfigMismatch {
		errors.LogError(context.Background(), "mKCP #", c.meta.Conversation, ": ", err)
		c.SetState(StateTerminated)
	}
	return segments
}
