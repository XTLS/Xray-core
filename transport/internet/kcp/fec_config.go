package kcp

import (
	"fmt"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/kcp/fec"
	"time"
)

func (c *Config) ValidateFEC() error { _, err := c.fecOptions(); return err }
func (c *Config) fecOptions() (*fecOptions, error) {
	f := c.GetFec()
	if !f.GetEnabled() {
		return nil, nil
	}
	kind, ok := fec.ParseCodecType(f.Type)
	if !ok {
		return nil, fmt.Errorf("mKCP fec.type must be ldpc or raptorq")
	}
	if f.DataShards == 0 || f.DataShards > fec.MaxDataShards || f.ParityShards == 0 || f.ParityShards > fec.MaxParityShards {
		return nil, fmt.Errorf("mKCP FEC shard counts must be in 1..64")
	}
	if f.MaxGroupDelayMs < 1 || f.MaxGroupDelayMs > 1000 {
		return nil, fmt.Errorf("mKCP fec.maxGroupDelayMs must be in 1..1000")
	}
	if f.LateRecoveryPolicy != "" && f.LateRecoveryPolicy != "drop" && f.LateRecoveryPolicy != "count_only" {
		return nil, fmt.Errorf("invalid mKCP fec.lateRecoveryPolicy")
	}
	if f.CountParityInCc != nil && !*f.CountParityInCc {
		return nil, fmt.Errorf("mKCP requires countParityInCC=true")
	}
	if c.Mtu < 21+fec.HeaderSize+fec.PrefixSize || c.Mtu > buf.Size {
		return nil, fmt.Errorf("mKCP FEC MTU must fit a complete ACK and the UDP buffer")
	}
	if c.Tti == 0 || c.Tti > 1000 || c.CwndMultiplier == 0 {
		return nil, fmt.Errorf("mKCP FEC requires a valid TTI and congestion window")
	}
	if c.UplinkCapacity == 0 {
		return nil, fmt.Errorf("mKCP FEC requires nonzero uplinkCapacity")
	}
	return &fecOptions{kind: kind, k: int(f.DataShards), p: int(f.ParityShards), delay: time.Duration(f.MaxGroupDelayMs) * time.Millisecond, countOnly: f.LateRecoveryPolicy == "count_only"}, nil
}
