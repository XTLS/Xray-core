package dispatcher

type SessionConfig struct{}

type Config struct {
	Settings *SessionConfig `json:"settings,omitempty"`
}
