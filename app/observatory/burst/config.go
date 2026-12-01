package burst

type Config struct {
	// The selectors for outbound under observation
	SubjectSelector []string          `json:"subjectSelector,omitempty"`
	PingConfig      *HealthPingConfig `json:"pingConfig,omitempty"`
}

type HealthPingConfig struct {
	// destination url, need 204 for success return
	// default https://connectivitycheck.gstatic.com/generate_204
	Destination string `json:"destination,omitempty"`
	// connectivity check url
	Connectivity string `json:"connectivity,omitempty"`
	// health check interval, int64 values of time.Duration
	Interval int64 `json:"interval,omitempty"`
	// sampling count is the amount of recent ping results which are kept for calculation
	SamplingCount int32 `json:"samplingCount,omitempty"`
	// ping timeout, int64 values of time.Duration
	Timeout int64 `json:"timeout,omitempty"`
	// http method to make request
	HttpMethod string `json:"httpMethod,omitempty"`
}
