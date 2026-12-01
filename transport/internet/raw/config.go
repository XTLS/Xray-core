package raw

type Config struct {
	HeaderSettings      interface{} `json:"headerSettings,omitempty"`
	AcceptProxyProtocol bool        `json:"acceptProxyProtocol,omitempty"`
}
