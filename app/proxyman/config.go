package proxyman

import (
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

type InboundConfig struct{}

type SniffingConfig struct {
	// Whether or not to enable content sniffing on an inbound connection.
	Enabled bool `json:"enabled,omitempty"`
	// Override target destination if sniff'ed protocol is in the given list.
	// Supported values are "http", "tls", "fakedns".
	DestinationOverride []string              `json:"destinationOverride,omitempty"`
	DomainsExcluded     []*geodata.DomainRule `json:"domainsExcluded,omitempty"`
	IpsExcluded         []*geodata.IPRule     `json:"ipsExcluded,omitempty"`
	// Whether should only try to sniff metadata without waiting for client input.
	// Can be used to support SMTP like protocol where server send the first
	// message.
	MetadataOnly bool `json:"metadataOnly,omitempty"`
	RouteOnly    bool `json:"routeOnly,omitempty"`
}

func (x *SniffingConfig) GetEnabled() bool {
	if x != nil {
		return x.Enabled
	}
	return false
}

type ReceiverConfig struct {
	// PortList specifies the ports which the Receiver should listen on.
	PortList *net.PortList `json:"portList,omitempty"`
	// Listen specifies the IP address that the Receiver should listen on.
	Listen                     *net.IPOrDomain        `json:"listen,omitempty"`
	StreamSettings             *internet.StreamConfig `json:"streamSettings,omitempty"`
	ReceiveOriginalDestination bool                   `json:"receiveOriginalDestination,omitempty"`
	SniffingSettings           *SniffingConfig        `json:"sniffingSettings,omitempty"`
}

type InboundHandlerConfig struct {
	Tag              string      `json:"tag,omitempty"`
	ReceiverSettings interface{} `json:"receiverSettings,omitempty"`
	ProxySettings    interface{} `json:"proxySettings,omitempty"`
}

type OutboundConfig struct{}

type SenderConfig struct {
	// Send traffic through the given IP. Only IP is allowed.
	Via            *net.IPOrDomain         `json:"via,omitempty"`
	StreamSettings *internet.StreamConfig  `json:"streamSettings,omitempty"`
	ViaCidr        string                  `json:"viaCidr,omitempty"`
	TargetStrategy internet.DomainStrategy `json:"targetStrategy,omitempty"`
}

func BuildSniffingRequest(config *SniffingConfig) (session.SniffingRequest, error) {
	if config == nil {
		return session.SniffingRequest{}, nil
	}

	request := session.SniffingRequest{
		Enabled:                        config.Enabled,
		OverrideDestinationForProtocol: config.DestinationOverride,
		MetadataOnly:                   config.MetadataOnly,
		RouteOnly:                      config.RouteOnly,
	}
	if len(config.DomainsExcluded) > 0 {
		excludeForDomain, err := geodata.DomainReg.BuildDomainMatcher(config.DomainsExcluded)
		if err != nil {
			return session.SniffingRequest{}, err
		}
		request.ExcludeForDomain = excludeForDomain
	}
	if len(config.IpsExcluded) > 0 {
		excludeForIP, err := geodata.IPReg.BuildIPMatcher(config.IpsExcluded)
		if err != nil {
			return session.SniffingRequest{}, err
		}
		request.ExcludeForIP = excludeForIP
	}
	return request, nil
}
