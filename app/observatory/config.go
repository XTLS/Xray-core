package observatory

type ObservationResult struct {
	Status []*OutboundStatus `json:"status,omitempty"`
}

func (x *ObservationResult) GetStatus() []*OutboundStatus {
	if x != nil {
		return x.Status
	}
	return nil
}

type HealthPingMeasurementResult struct {
	All       int64 `json:"all,omitempty"`
	Fail      int64 `json:"fail,omitempty"`
	Deviation int64 `json:"deviation,omitempty"`
	Average   int64 `json:"average,omitempty"`
	Max       int64 `json:"max,omitempty"`
	Min       int64 `json:"min,omitempty"`
}

type OutboundStatus struct {
	// Alive reports whether this outbound is usable.
	Alive bool `json:"alive,omitempty"`
	// Delay is the time for the probe request to finish, in milliseconds.
	Delay int64 `json:"delay,omitempty"`
	// LastErrorReason describes the last failure to relay a probe request.
	LastErrorReason string `json:"lastErrorReason,omitempty"`
	OutboundTag     string `json:"outboundTag,omitempty"`
	// LastSeenTime is when this outbound was last known to be alive.
	LastSeenTime int64 `json:"lastSeenTime,omitempty"`
	// LastTryTime is when this outbound was last probed.
	LastTryTime int64                        `json:"lastTryTime,omitempty"`
	HealthPing  *HealthPingMeasurementResult `json:"healthPing,omitempty"`
}

type ProbeResult struct {
	// Alive reports whether this outbound is usable.
	Alive bool `json:"alive,omitempty"`
	// Delay is the time for the probe request to finish, in milliseconds.
	Delay int64 `json:"delay,omitempty"`
	// LastErrorReason describes the failure to relay the probe request.
	LastErrorReason string `json:"lastErrorReason,omitempty"`
}

type Intensity struct {
	// ProbeInterval is the interval between probes, in milliseconds.
	ProbeInterval uint32 `json:"probeInterval,omitempty"`
}

type Config struct {
	// SubjectSelector selects the outbounds to observe.
	SubjectSelector   []string `json:"subjectSelector,omitempty"`
	ProbeUrl          string   `json:"probeUrl,omitempty"`
	ProbeInterval     int64    `json:"probeInterval,omitempty"`
	EnableConcurrency bool     `json:"enableConcurrency,omitempty"`
}
