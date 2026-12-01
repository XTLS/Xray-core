package metrics

// Config is the settings for metrics.
type Config struct {
	// Tag of the outbound handler that handles metrics http connections.
	Tag    string `json:"tag,omitempty"`
	Listen string `json:"listen,omitempty"`
}
