package freedom

import (
	"strconv"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport/internet"
)

type RuleAction int32

const (
	RuleAction_Allow RuleAction = 0
	RuleAction_Block RuleAction = 1
)

func (x RuleAction) String() string {
	switch x {
	case RuleAction_Allow:
		return "Allow"
	case RuleAction_Block:
		return "Block"
	default:
		return strconv.Itoa(int(x))
	}
}

type DestinationOverride struct {
	Server *protocol.ServerEndpoint `json:"server,omitempty"`
}

type Fragment struct {
	PacketsFrom uint64 `json:"packetsFrom,omitempty"`
	PacketsTo   uint64 `json:"packetsTo,omitempty"`
	LengthMin   uint64 `json:"lengthMin,omitempty"`
	LengthMax   uint64 `json:"lengthMax,omitempty"`
	IntervalMin uint64 `json:"intervalMin,omitempty"`
	IntervalMax uint64 `json:"intervalMax,omitempty"`
	MaxSplitMin uint64 `json:"maxSplitMin,omitempty"`
	MaxSplitMax uint64 `json:"maxSplitMax,omitempty"`
}

type Noise struct {
	LengthMin uint64 `json:"lengthMin,omitempty"`
	LengthMax uint64 `json:"lengthMax,omitempty"`
	DelayMin  uint64 `json:"delayMin,omitempty"`
	DelayMax  uint64 `json:"delayMax,omitempty"`
	Packet    []byte `json:"packet,omitempty"`
	ApplyTo   string `json:"applyTo,omitempty"`
}

type Range struct {
	Min uint64 `json:"min,omitempty"`
	Max uint64 `json:"max,omitempty"`
}

type Reply struct {
	Type               string `json:"type,omitempty"`
	CustomResponseData []byte `json:"customResponseData,omitempty"`
}

type FirewallConfig struct {
	Action   RuleAction        `json:"action,omitempty"`
	Networks []net.Network     `json:"networks,omitempty"`
	PortList *net.PortList     `json:"portList,omitempty"`
	Ip       []*geodata.IPRule `json:"ip,omitempty"`
	Delay    *Range            `json:"delay,omitempty"`
	LogLevel *log.Severity     `json:"logLevel,omitempty"`
	Reply    *Reply            `json:"reply,omitempty"`
}

func (x *FirewallConfig) GetAction() RuleAction {
	if x != nil {
		return x.Action
	}
	return RuleAction_Allow
}

func (x *FirewallConfig) GetDelay() *Range {
	if x != nil {
		return x.Delay
	}
	return nil
}

type Config struct {
	DomainStrategy      internet.DomainStrategy `json:"domainStrategy,omitempty"`
	DestinationOverride *DestinationOverride    `json:"destinationOverride,omitempty"`
	UserLevel           uint32                  `json:"userLevel,omitempty"`
	Fragment            *Fragment               `json:"fragment,omitempty"`
	Noises              []*Noise                `json:"noises,omitempty"`
	Firewall            []*FirewallConfig       `json:"firewall,omitempty"`
}
