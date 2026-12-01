package configpb

// Config is the master config of Xray. Xray takes this config as input and
// functions accordingly.
type Config struct {
	// Inbound handler configurations. Must have at least one item.
	Inbound []*InboundHandlerConfig `json:"inbound,omitempty"`
	// Outbound handler configurations. Must have at least one item. The first
	// item is used as default for routing.
	Outbound []*OutboundHandlerConfig `json:"outbound,omitempty"`
	// App is for configurations of all features in Xray.
	App []interface{} `json:"app,omitempty"`
	// Configuration for extensions. The config may not work if corresponding
	// extension is not loaded into Xray. Xray will ignore such config during
	// initialization.
	Extension []interface{} `json:"extension,omitempty"`
}

// InboundHandlerConfig is the configuration for inbound handler.
type InboundHandlerConfig struct {
	// Tag of the inbound handler. The tag must be unique among all inbound
	// handlers.
	Tag string `json:"tag,omitempty"`
	// Settings for how this inbound proxy is handled.
	ReceiverSettings interface{} `json:"receiverSettings,omitempty"`
	// Settings for inbound proxy. Must be one of the inbound proxies.
	ProxySettings interface{} `json:"proxySettings,omitempty"`
}

// OutboundHandlerConfig is the configuration for outbound handler.
type OutboundHandlerConfig struct {
	// Tag of this outbound handler.
	Tag string `json:"tag,omitempty"`
	// Settings for how to dial connection for this outbound handler.
	SenderSettings interface{} `json:"senderSettings,omitempty"`
	// Settings for this outbound proxy. Must be one of the outbound proxies.
	ProxySettings interface{} `json:"proxySettings,omitempty"`
	// If not zero, this outbound will be expired in seconds. Not used for now.
	Expire int64 `json:"expire,omitempty"`
	// Comment of this outbound handler. Not used for now.
	Comment string `json:"comment,omitempty"`
}
