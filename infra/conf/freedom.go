package conf

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

type FreedomConfig struct {
	TargetStrategy string                   `json:"targetStrategy"`
	DomainStrategy string                   `json:"domainStrategy"`
	Redirect       string                   `json:"redirect"`
	UserLevel      uint32                   `json:"userLevel"`
	Fragment       *Fragment                `json:"fragment"`
	Noise          *Noise                   `json:"noise"`
	Noises         []*Noise                 `json:"noises"`
	ProxyProtocol  uint32                   `json:"proxyProtocol"`
	IPsBlocked     *StringList              `json:"ipsBlocked"`
	Firewall       []*FreedomFirewallConfig `json:"firewall"`
	FinalRules     []*FreedomFirewallConfig `json:"finalRules"`
	Turn           *TurnConfig              `json:"turn"`
}

// TurnConfig is the "turn" setting of freedom.
type TurnConfig struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
	Realm    string `json:"realm"`
}

func (c *TurnConfig) Build() *freedom.Turn {
	if c == nil {
		return nil
	}
	return &freedom.Turn{
		Server:   c.Server,
		Username: c.Username,
		Password: c.Password,
		Realm:    c.Realm,
	}
}

type Fragment struct {
	Packets  string      `json:"packets"`
	Length   *Int32Range `json:"length"`
	Interval *Int32Range `json:"interval"`
	MaxSplit *Int32Range `json:"maxSplit"`
}

type Noise struct {
	Type    string      `json:"type"`
	Packet  string      `json:"packet"`
	Delay   *Int32Range `json:"delay"`
	ApplyTo string      `json:"applyTo"`
}

type FreedomFirewallConfig struct {
	Action     string              `json:"action"`
	Network    *NetworkList        `json:"network"`
	Port       *PortList           `json:"port"`
	IP         *StringList         `json:"ip"`
	Delay      *Int32Range         `json:"delay"`
	LogLevel   string              `json:"logLevel"`
	Reply      *FreedomReplyConfig `json:"reply"`
	BlockDelay *Int32Range         `json:"blockDelay"`
}

type FreedomReplyConfig struct {
	Type               string `json:"type"`
	CustomResponseData string `json:"customResponseData"`
}

func (c *FreedomReplyConfig) Build() (*freedom.Reply, error) {
	replyType := strings.ToLower(c.Type)
	switch replyType {
	case "none", "":
		return &freedom.Reply{Type: "none"}, nil
	case "http":
		return &freedom.Reply{Type: "http"}, nil
	case "custom":
		data, err := base64.StdEncoding.DecodeString(c.CustomResponseData)
		if err != nil {
			return nil, errors.New("failed to decode custom reply data: " + err.Error())
		}
		return &freedom.Reply{Type: "custom", CustomResponseData: data}, nil
	default:
		return nil, errors.New("unknown firewall reply: " + replyType)
	}
}

// Build implements Buildable
func (c *FreedomConfig) Build() (proto.Message, error) {
	if c.IPsBlocked != nil {
		// todo: remove legacy
		errors.LogWarning(context.Background(), `The feature "ipsBlocked" has been removed and migrated to "firewall". Please update your config(s) according to release note and documentation.`)
	}

	config := new(freedom.Config)
	config.Turn = c.Turn.Build()
	targetStrategy := c.TargetStrategy
	if targetStrategy == "" {
		targetStrategy = c.DomainStrategy
	}
	switch strings.ToLower(targetStrategy) {
	case "asis", "":
		config.DomainStrategy = internet.DomainStrategy_AS_IS
	case "useip":
		config.DomainStrategy = internet.DomainStrategy_USE_IP
	case "useipv4":
		config.DomainStrategy = internet.DomainStrategy_USE_IP4
	case "useipv6":
		config.DomainStrategy = internet.DomainStrategy_USE_IP6
	case "useipv4v6":
		config.DomainStrategy = internet.DomainStrategy_USE_IP46
	case "useipv6v4":
		config.DomainStrategy = internet.DomainStrategy_USE_IP64
	case "forceip":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP
	case "forceipv4":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP4
	case "forceipv6":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP6
	case "forceipv4v6":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP46
	case "forceipv6v4":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP64
	default:
		return nil, errors.New("unsupported domain strategy: ", targetStrategy)
	}

	if c.Fragment != nil {
		errors.PrintDeprecatedFeatureWarning(`"fragment" in Freedom`, `"fragment" in "streamSettings.finalmask.tcp"`)
		config.Fragment = new(freedom.Fragment)

		switch strings.ToLower(c.Fragment.Packets) {
		case "tlshello":
			// TLS Hello Fragmentation (into multiple handshake messages)
			config.Fragment.PacketsFrom = 0
			config.Fragment.PacketsTo = 1
		case "":
			// TCP Segmentation (all packets)
			config.Fragment.PacketsFrom = 0
			config.Fragment.PacketsTo = 0
		default:
			// TCP Segmentation (range)
			from, to, err := ParseRangeString(c.Fragment.Packets)
			if err != nil {
				return nil, errors.New("Invalid PacketsFrom").Base(err)
			}
			config.Fragment.PacketsFrom = uint64(from)
			config.Fragment.PacketsTo = uint64(to)
			if config.Fragment.PacketsFrom == 0 {
				return nil, errors.New("PacketsFrom can't be 0")
			}
		}

		{
			if c.Fragment.Length == nil {
				return nil, errors.New("Length can't be empty")
			}
			config.Fragment.LengthMin = uint64(c.Fragment.Length.From)
			config.Fragment.LengthMax = uint64(c.Fragment.Length.To)
			if config.Fragment.LengthMin == 0 {
				return nil, errors.New("LengthMin can't be 0")
			}
		}

		{
			if c.Fragment.Interval == nil {
				return nil, errors.New("Interval can't be empty")
			}
			config.Fragment.IntervalMin = uint64(c.Fragment.Interval.From)
			config.Fragment.IntervalMax = uint64(c.Fragment.Interval.To)
		}

		{
			if c.Fragment.MaxSplit != nil {
				config.Fragment.MaxSplitMin = uint64(c.Fragment.MaxSplit.From)
				config.Fragment.MaxSplitMax = uint64(c.Fragment.MaxSplit.To)
			}
		}
	}

	if c.Noise != nil {
		return nil, errors.PrintRemovedFeatureError("noise = { ... }", "noises = [ { ... } ]")
	}

	if c.Noises != nil {
		errors.PrintDeprecatedFeatureWarning(`"noises" in Freedom`, `"noise" in "streamSettings.finalmask.udp"`)
		for _, n := range c.Noises {
			NConfig, err := ParseNoise(n)
			if err != nil {
				return nil, err
			}
			config.Noises = append(config.Noises, NConfig)
		}
	}

	config.UserLevel = c.UserLevel

	if len(c.Redirect) > 0 {
		host, portStr, err := net.SplitHostPort(c.Redirect)
		if err != nil {
			return nil, errors.New("invalid redirect address: ", c.Redirect, ": ", err).Base(err)
		}
		port, err := xnet.PortFromString(portStr)
		if err != nil {
			return nil, errors.New("invalid redirect port: ", c.Redirect, ": ", err).Base(err)
		}
		config.DestinationOverride = &freedom.DestinationOverride{
			Server: &protocol.ServerEndpoint{
				Port: uint32(port),
			},
		}

		if len(host) > 0 {
			config.DestinationOverride.Server.Address = xnet.NewIPOrDomain(xnet.ParseAddress(host))
		}
	}

	if c.ProxyProtocol > 0 && c.ProxyProtocol <= 2 {
		errors.PrintDeprecatedFeatureWarning(`"proxyProtocol" in Freedom`, `"proxy-protocol" in "streamSettings.finalmask.tcp"`)
	}

	firewall := c.Firewall
	if c.FinalRules != nil {
		errors.PrintDeprecatedFeatureWarning("finalRules", "firewall")
		if firewall == nil {
			firewall = c.FinalRules
		}
	}
	for _, r := range firewall {
		rule, err := r.Build()
		if err != nil {
			return nil, err
		}
		config.Firewall = append(config.Firewall, rule)
	}

	return config, nil
}

func ParseNoise(noise *Noise) (*freedom.Noise, error) {
	var err error
	NConfig := new(freedom.Noise)
	noise.Packet = strings.TrimSpace(noise.Packet)

	switch noise.Type {
	case "rand":
		min, max, err := ParseRangeString(noise.Packet)
		if err != nil {
			return nil, errors.New("invalid value for rand Length").Base(err)
		}
		NConfig.LengthMin = uint64(min)
		NConfig.LengthMax = uint64(max)
		if NConfig.LengthMin == 0 {
			return nil, errors.New("rand lengthMin or lengthMax cannot be 0")
		}

	case "str":
		// user input string
		NConfig.Packet = []byte(noise.Packet)

	case "hex":
		// user input hex
		NConfig.Packet, err = hex.DecodeString(noise.Packet)
		if err != nil {
			return nil, errors.New("Invalid hex string").Base(err)
		}

	case "base64":
		// user input base64
		NConfig.Packet, err = base64.RawURLEncoding.DecodeString(strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(noise.Packet))
		if err != nil {
			return nil, errors.New("Invalid base64 string").Base(err)
		}

	default:
		return nil, errors.New("Invalid packet, only rand/str/hex/base64 are supported")
	}

	if noise.Delay != nil {
		NConfig.DelayMin = uint64(noise.Delay.From)
		NConfig.DelayMax = uint64(noise.Delay.To)
	}
	switch strings.ToLower(noise.ApplyTo) {
	case "", "ip", "all":
		NConfig.ApplyTo = "ip"
	case "ipv4":
		NConfig.ApplyTo = "ipv4"
	case "ipv6":
		NConfig.ApplyTo = "ipv6"
	default:
		return nil, errors.New("Invalid applyTo, only ip/ipv4/ipv6 are supported")
	}
	return NConfig, nil
}

func (c *FreedomFirewallConfig) Build() (*freedom.FirewallConfig, error) {
	rule := &freedom.FirewallConfig{}

	switch strings.ToLower(c.Action) {
	case "allow":
		rule.Action = freedom.RuleAction_Allow
	case "block":
		rule.Action = freedom.RuleAction_Block
	default:
		return nil, errors.New("unknown action: ", c.Action)
	}

	if c.Network != nil {
		rule.Networks = c.Network.Build()
	}

	if c.Port != nil {
		rule.PortList = c.Port.Build()
	}

	if c.IP != nil {
		rules, err := geodata.ParseIPRules(*c.IP)
		if err != nil {
			return nil, err
		}
		rule.Ip = rules
	}

	if c.BlockDelay != nil {
		errors.PrintDeprecatedFeatureWarning("firewall.blockDelay", "firewall.delay")
		c.Delay = c.BlockDelay
	}

	if rule.Action != freedom.RuleAction_Block {
		if c.Delay != nil || c.LogLevel != "" || c.Reply != nil {
			return nil, errors.New("delay, logLevel and reply are only supported for firewall action block")
		}
		return rule, nil
	}

	if c.Delay != nil {
		rule.Delay = &freedom.Range{
			Min: uint64(c.Delay.From),
			Max: uint64(c.Delay.To),
		}
	}

	if c.Reply != nil {
		reply, err := c.Reply.Build()
		if err != nil {
			return nil, err
		}
		rule.Reply = reply
	}

	switch strings.ToLower(c.LogLevel) {
	case "", "info":
		rule.LogLevel = log.Severity_Info.Enum()
	case "none":
		rule.LogLevel = log.Severity_Unknown.Enum()
	case "debug":
		rule.LogLevel = log.Severity_Debug.Enum()
	case "warning":
		rule.LogLevel = log.Severity_Warning.Enum()
	case "error":
		rule.LogLevel = log.Severity_Error.Enum()
	default:
		return nil, errors.New("unknown firewall.logLevel: ", c.LogLevel)
	}

	return rule, nil
}
