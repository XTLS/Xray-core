package buf

// Link is a utility for connecting between an inbound and an outbound proxy handler.
type Link struct {
	Reader Reader
	Writer Writer
}
