package dns

import (
	"strconv"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
)

type RuleAction int32

const (
	RuleAction_Direct RuleAction = 0
	RuleAction_Drop   RuleAction = 1
	RuleAction_Return RuleAction = 2
	RuleAction_Hijack RuleAction = 3
)

func (x RuleAction) String() string {
	switch x {
	case RuleAction_Direct:
		return "Direct"
	case RuleAction_Drop:
		return "Drop"
	case RuleAction_Return:
		return "Return"
	case RuleAction_Hijack:
		return "Hijack"
	default:
		return strconv.Itoa(int(x))
	}
}

type DNSRuleConfig struct {
	Action RuleAction            `json:"action,omitempty"`
	QType  []int32               `json:"qType,omitempty"`
	Domain []*geodata.DomainRule `json:"domain,omitempty"`
	RCode  uint32                `json:"rCode,omitempty"`
}

type Config struct {
	UserLevel     uint32           `json:"userLevel,omitempty"`
	Rule          []*DNSRuleConfig `json:"rule,omitempty"`
	RewriteServer *net.Endpoint    `json:"rewriteServer,omitempty"`
}
