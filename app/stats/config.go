package stats

type Config struct{}

type ChannelConfig struct {
	Blocking        bool  `json:"blocking,omitempty"`
	SubscriberLimit int32 `json:"subscriberLimit,omitempty"`
	BufferSize      int32 `json:"bufferSize,omitempty"`
}
