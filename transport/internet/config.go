package internet

import (
	"reflect"
	"strconv"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

type ConfigCreator func() interface{}

// Transport groups the configuration, dialer constructor, and optional listener for a protocol.
type Transport struct {
	NewConfig ConfigCreator
	NewDialer NewDialerFunc
	Listen    ListenFunc
}

// Transports maps protocol names to their implementations. Core installs the built-in transports.
// Update entries before building transport configurations or starting connections.
var Transports = map[string]Transport{}

var globalSecurityConfigCreatorCache = make(map[string]ConfigCreator)

var strategy = [11][3]byte{
	//              name        strategy,   prefer, fallback
	{0, 0, 0}, //   AsIs        none,       /,      /
	{1, 0, 0}, //   UseIP       use,        both,   none
	{1, 4, 0}, //   UseIPv4     use,        4,      none
	{1, 6, 0}, //   UseIPv6     use,        6,      none
	{1, 4, 6}, //   UseIPv4v6   use,        4,      6
	{1, 6, 4}, //   UseIPv6v4   use,        6,      4
	{2, 0, 0}, //   ForceIP     force,      both,   none
	{2, 4, 0}, //   ForceIPv4   force,      4,      none
	{2, 6, 0}, //   ForceIPv6   force,      6,      none
	{2, 4, 6}, //   ForceIPv4v6 force,      4,      6
	{2, 6, 4}, //   ForceIPv6v4 force,      6,      4
}

func CreateTransportConfig(name string) (interface{}, error) {
	creator := Transports[name].NewConfig
	if creator == nil {
		return nil, errors.New("unknown transport protocol: ", name)
	}
	return creator(), nil
}

func RegisterSecurityConfigCreator(name string, creator ConfigCreator) error {
	if _, found := globalSecurityConfigCreatorCache[name]; found {
		return errors.New("security ", name, " is already registered")
	}
	globalSecurityConfigCreatorCache[name] = creator
	return nil
}

func (c *TransportConfig) GetTypedSettings() (interface{}, error) {
	return c.Settings, nil
}

func normalizeProtocolName(name string) string {
	switch name {
	case "", "tcp":
		return "raw"
	case "splithttp":
		return "xhttp"
	default:
		return name
	}
}

func (c *TransportConfig) GetUnifiedProtocolName() string {
	return normalizeProtocolName(c.ProtocolName)
}

func (c *StreamConfig) GetEffectiveProtocol() string {
	if c == nil {
		return "raw"
	}
	return normalizeProtocolName(c.ProtocolName)
}

func (c *StreamConfig) GetEffectiveTransportSettings() (interface{}, error) {
	protocol := c.GetEffectiveProtocol()
	return c.GetTransportSettingsFor(protocol)
}

func (c *StreamConfig) GetTransportSettingsFor(protocol string) (interface{}, error) {
	if c != nil {
		for _, settings := range c.TransportSettings {
			if settings != nil && settings.GetUnifiedProtocolName() == protocol && settings.Settings != nil {
				return settings.GetTypedSettings()
			}
		}
	}

	return CreateTransportConfig(protocol)
}

func (c *StreamConfig) GetEffectiveSecuritySettings() (interface{}, error) {
	if c == nil || c.SecurityType == "" {
		return nil, errors.New("empty security type")
	}
	creator, ok := globalSecurityConfigCreatorCache[c.SecurityType]
	if !ok {
		return nil, errors.New("unknown security type: ", c.SecurityType)
	}
	if len(c.SecuritySettings) == 0 {
		return creator(), nil
	}
	expectedType := reflect.TypeOf(creator())
	for _, settings := range c.SecuritySettings {
		if settings == nil {
			continue
		}
		rv := reflect.ValueOf(settings)
		if rv.Kind() == reflect.Ptr && rv.IsNil() {
			continue
		}
		if rv.Type() == expectedType {
			return settings, nil
		}
	}
	return nil, errors.New("security settings type mismatch for ", c.SecurityType)
}

func (c *StreamConfig) HasSecuritySettings() bool {
	return c != nil && (len(c.SecuritySettings) > 0 || c.SecurityType != "")
}

func (m SocketConfig_TProxyMode) IsEnabled() bool {
	return m != SocketConfig_Off
}

func (s DomainStrategy) HasStrategy() bool {
	return strategy[s][0] != 0
}

func (s DomainStrategy) ForceIP() bool {
	return strategy[s][0] == 2
}

func (s DomainStrategy) PreferIP4() bool {
	return strategy[s][1] == 4 || strategy[s][1] == 0
}

func (s DomainStrategy) PreferIP6() bool {
	return strategy[s][1] == 6 || strategy[s][1] == 0
}

func (s DomainStrategy) HasFallback() bool {
	return strategy[s][2] != 0
}

func (s DomainStrategy) FallbackIP4() bool {
	return strategy[s][2] == 4
}

func (s DomainStrategy) FallbackIP6() bool {
	return strategy[s][2] == 6
}

func (s DomainStrategy) GetDynamicStrategy(addrFamily net.AddressFamily) DomainStrategy {
	if addrFamily.IsDomain() {
		return s
	}
	switch s {
	case DomainStrategy_USE_IP:
		if addrFamily.IsIPv4() {
			return DomainStrategy_USE_IP46
		} else if addrFamily.IsIPv6() {
			return DomainStrategy_USE_IP64
		}
	case DomainStrategy_FORCE_IP:
		if addrFamily.IsIPv4() {
			return DomainStrategy_FORCE_IP46
		} else if addrFamily.IsIPv6() {
			return DomainStrategy_FORCE_IP64
		}
	default:
	}
	return s
}

// MemoryStreamConfig is a parsed form of StreamConfig.
type MemoryStreamConfig struct {
	FinalMask

	Destination      *net.Destination
	ProtocolName     string
	ProtocolSettings interface{}
	SecurityType     string
	SecuritySettings interface{}
	QuicParams       *QuicParams
	DownloadSettings *MemoryStreamConfig
}

// ToMemoryStreamConfig converts a StreamConfig to MemoryStreamConfig. It returns a default non-nil MemoryStreamConfig for nil input.
func ToMemoryStreamConfig(s *StreamConfig) (*MemoryStreamConfig, error) {
	ets, err := s.GetEffectiveTransportSettings()
	if err != nil {
		return nil, err
	}

	mss := &MemoryStreamConfig{
		ProtocolName:     s.GetEffectiveProtocol(),
		ProtocolSettings: ets,
	}

	if s != nil {
		if s.Address != nil {
			mss.Destination = &net.Destination{
				Address: s.Address.AsAddress(),
				Port:    net.Port(s.Port),
				Network: net.Network_TCP,
			}
		}
		if s.SocketSettings != nil {
			sockCopy := *s.SocketSettings
			mss.SocketSettings = &sockCopy
		}
	}

	if s != nil && s.HasSecuritySettings() {
		ess, err := s.GetEffectiveSecuritySettings()
		if err != nil {
			return nil, err
		}
		mss.SecurityType = s.SecurityType
		mss.SecuritySettings = ess
	}

	var tcpMasks []TCPMask
	var udpMasks []UDPMask
	if s != nil {
		for i := range s.Tcpmasks {
			mask, ok := s.Tcpmasks[i].(TCPMask)
			if !ok {
				return nil, errors.New("invalid tcp finalmask config")
			}
			tcpMasks = append(tcpMasks, mask)
		}
		for i := range s.Udpmasks {
			mask, ok := s.Udpmasks[i].(UDPMask)
			if !ok {
				return nil, errors.New("invalid udp finalmask config")
			}
			udpMasks = append(udpMasks, mask)
		}
	}
	mss.FinalMask = NewFinalMask(tcpMasks, udpMasks, mss.SocketSettings)

	if s != nil && s.QuicParams != nil {
		mss.QuicParams = s.QuicParams
	}

	return mss, nil
}

type DomainStrategy int32

const (
	DomainStrategy_AS_IS      DomainStrategy = 0
	DomainStrategy_USE_IP     DomainStrategy = 1
	DomainStrategy_USE_IP4    DomainStrategy = 2
	DomainStrategy_USE_IP6    DomainStrategy = 3
	DomainStrategy_USE_IP46   DomainStrategy = 4
	DomainStrategy_USE_IP64   DomainStrategy = 5
	DomainStrategy_FORCE_IP   DomainStrategy = 6
	DomainStrategy_FORCE_IP4  DomainStrategy = 7
	DomainStrategy_FORCE_IP6  DomainStrategy = 8
	DomainStrategy_FORCE_IP46 DomainStrategy = 9
	DomainStrategy_FORCE_IP64 DomainStrategy = 10
)

func (x DomainStrategy) String() string {
	switch x {
	case DomainStrategy_AS_IS:
		return "AS_IS"
	case DomainStrategy_USE_IP:
		return "USE_IP"
	case DomainStrategy_USE_IP4:
		return "USE_IP4"
	case DomainStrategy_USE_IP6:
		return "USE_IP6"
	case DomainStrategy_USE_IP46:
		return "USE_IP46"
	case DomainStrategy_USE_IP64:
		return "USE_IP64"
	case DomainStrategy_FORCE_IP:
		return "FORCE_IP"
	case DomainStrategy_FORCE_IP4:
		return "FORCE_IP4"
	case DomainStrategy_FORCE_IP6:
		return "FORCE_IP6"
	case DomainStrategy_FORCE_IP46:
		return "FORCE_IP46"
	case DomainStrategy_FORCE_IP64:
		return "FORCE_IP64"
	}
	return strconv.Itoa(int(x))
}

type AddressPortStrategy int32

const (
	AddressPortStrategy_None              AddressPortStrategy = 0
	AddressPortStrategy_SrvPortOnly       AddressPortStrategy = 1
	AddressPortStrategy_SrvAddressOnly    AddressPortStrategy = 2
	AddressPortStrategy_SrvPortAndAddress AddressPortStrategy = 3
	AddressPortStrategy_TxtPortOnly       AddressPortStrategy = 4
	AddressPortStrategy_TxtAddressOnly    AddressPortStrategy = 5
	AddressPortStrategy_TxtPortAndAddress AddressPortStrategy = 6
)

func (x AddressPortStrategy) String() string {
	switch x {
	case AddressPortStrategy_None:
		return "None"
	case AddressPortStrategy_SrvPortOnly:
		return "SrvPortOnly"
	case AddressPortStrategy_SrvAddressOnly:
		return "SrvAddressOnly"
	case AddressPortStrategy_SrvPortAndAddress:
		return "SrvPortAndAddress"
	case AddressPortStrategy_TxtPortOnly:
		return "TxtPortOnly"
	case AddressPortStrategy_TxtAddressOnly:
		return "TxtAddressOnly"
	case AddressPortStrategy_TxtPortAndAddress:
		return "TxtPortAndAddress"
	}
	return strconv.Itoa(int(x))
}

type SocketConfig_TProxyMode int32

const (
	// TProxy is off.
	SocketConfig_Off SocketConfig_TProxyMode = 0
	// TProxy mode.
	SocketConfig_TProxy SocketConfig_TProxyMode = 1
	// Redirect mode.
	SocketConfig_Redirect SocketConfig_TProxyMode = 2
)

func (x SocketConfig_TProxyMode) String() string {
	switch x {
	case SocketConfig_Off:
		return "Off"
	case SocketConfig_TProxy:
		return "TProxy"
	case SocketConfig_Redirect:
		return "Redirect"
	}
	return strconv.Itoa(int(x))
}

type TransportConfig struct {
	// Transport protocol name.
	ProtocolName string `json:"protocolName,omitempty"`
	// Specific transport protocol settings.
	Settings interface{} `json:"settings,omitempty"`
}

type StreamConfig struct {
	Address *net.IPOrDomain `json:"address,omitempty"`
	Port    uint32          `json:"port,omitempty"`
	// Effective network.
	ProtocolName      string             `json:"protocolName,omitempty"`
	TransportSettings []*TransportConfig `json:"transportSettings,omitempty"`
	// Registered name of the transport security settings.
	SecurityType string `json:"securityType,omitempty"`
	// Transport security settings. They can be either TLS or REALITY.
	SecuritySettings []interface{} `json:"securitySettings,omitempty"`
	Udpmasks         []interface{} `json:"udpmasks,omitempty"`
	Tcpmasks         []interface{} `json:"tcpmasks,omitempty"`
	QuicParams       *QuicParams   `json:"quicParams,omitempty"`
	SocketSettings   *SocketConfig `json:"socketSettings,omitempty"`
}

func (x *StreamConfig) GetSecurityType() string {
	if x != nil {
		return x.SecurityType
	}
	return ""
}

type QuicParams struct {
	Congestion                    string `json:"congestion,omitempty"`
	BbrProfile                    string `json:"bbrProfile,omitempty"`
	BrutalUp                      uint64 `json:"brutalUp,omitempty"`
	BrutalDown                    uint64 `json:"brutalDown,omitempty"`
	BrutalDisableLossCompensation bool   `json:"brutalDisableLossCompensation,omitempty"`
	InitStreamReceiveWindow       uint64 `json:"initStreamReceiveWindow,omitempty"`
	MaxStreamReceiveWindow        uint64 `json:"maxStreamReceiveWindow,omitempty"`
	InitConnReceiveWindow         uint64 `json:"initConnReceiveWindow,omitempty"`
	MaxConnReceiveWindow          uint64 `json:"maxConnReceiveWindow,omitempty"`
	MaxIdleTimeout                int64  `json:"maxIdleTimeout,omitempty"`
	KeepAlivePeriod               int64  `json:"keepAlivePeriod,omitempty"`
	DisablePathMtuDiscovery       bool   `json:"disablePathMtuDiscovery,omitempty"`
	DisableChromeParrot           bool   `json:"disableChromeParrot,omitempty"`
	DisableGSO                    bool   `json:"disableGSO,omitempty"`
	MaxIncomingStreams            int64  `json:"maxIncomingStreams,omitempty"`
	DisableStatelessReset         bool   `json:"disableStatelessReset,omitempty"`
}

type CustomSockopt struct {
	System  string `json:"system,omitempty"`
	Network string `json:"network,omitempty"`
	Level   string `json:"level,omitempty"`
	Opt     string `json:"opt,omitempty"`
	Value   string `json:"value,omitempty"`
	Type    string `json:"type,omitempty"`
}

// SocketConfig is options to be applied on network sockets.
type SocketConfig struct {
	// Mark of the connection. If non-zero, the value will be set to SO_MARK.
	Mark int32 `json:"mark,omitempty"`
	// TFO is the state of TFO settings.
	Tfo int32 `json:"tfo,omitempty"`
	// TProxy is for enabling TProxy socket option.
	Tproxy SocketConfig_TProxyMode `json:"tproxy,omitempty"`
	// ReceiveOriginalDestAddress is for enabling IP_RECVORIGDSTADDR socket
	// option. This option is for UDP only.
	ReceiveOriginalDestAddress bool                 `json:"receiveOriginalDestAddress,omitempty"`
	AcceptProxyProtocol        bool                 `json:"acceptProxyProtocol,omitempty"`
	DomainStrategy             DomainStrategy       `json:"domainStrategy,omitempty"`
	DialerProxy                string               `json:"dialerProxy,omitempty"`
	TcpKeepAliveInterval       int32                `json:"tcpKeepAliveInterval,omitempty"`
	TcpKeepAliveIdle           int32                `json:"tcpKeepAliveIdle,omitempty"`
	TcpCongestion              string               `json:"tcpCongestion,omitempty"`
	Interface                  string               `json:"interface,omitempty"`
	V6Only                     bool                 `json:"v6only,omitempty"`
	TcpWindowClamp             int32                `json:"tcpWindowClamp,omitempty"`
	TcpUserTimeout             int32                `json:"tcpUserTimeout,omitempty"`
	TcpMaxSeg                  int32                `json:"tcpMaxSeg,omitempty"`
	Penetrate                  bool                 `json:"penetrate,omitempty"`
	TcpMptcp                   bool                 `json:"tcpMptcp,omitempty"`
	CustomSockopt              []*CustomSockopt     `json:"customSockopt,omitempty"`
	AddressPortStrategy        AddressPortStrategy  `json:"addressPortStrategy,omitempty"`
	HappyEyeballs              *HappyEyeballsConfig `json:"happyEyeballs,omitempty"`
	TrustedXForwardedFor       []string             `json:"trustedXForwardedFor,omitempty"`
}

func (x *SocketConfig) GetMark() int32 {
	if x != nil {
		return x.Mark
	}
	return 0
}

type HappyEyeballsConfig struct {
	PrioritizeIpv6   bool   `json:"prioritizeIpv6,omitempty"`
	Interleave       uint32 `json:"interleave,omitempty"`
	TryDelayMs       uint64 `json:"tryDelayMs,omitempty"`
	MaxConcurrentTry uint32 `json:"maxConcurrentTry,omitempty"`
}
