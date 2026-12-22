package version

type Config struct {
	CoreVersion string `json:"coreVersion,omitempty"`
	MinVersion  string `json:"minVersion,omitempty"`
	MaxVersion  string `json:"maxVersion,omitempty"`
}
