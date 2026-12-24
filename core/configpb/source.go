package configpb

// ConfigSource identifies a configuration file and its format.
type ConfigSource struct {
	Name   string
	Format string
}
