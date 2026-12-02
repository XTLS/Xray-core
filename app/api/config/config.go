package config

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

type Config struct {
	Tag    string `json:"tag"`
	Listen string `json:"listen"`
	Token  string `json:"token"`
}

func (c *Config) Validate() error {
	if c.Tag == "" && c.Listen == "" {
		return fmt.Errorf("api requires a tag or listen address")
	}
	if c.Listen != "" {
		_, _, err := ListenAddress(c.Listen)
		return err
	}
	return nil
}

// ListenAddress accepts host:port, absolute socket paths and unix:/path.
func ListenAddress(listen string) (network, address string, err error) {
	if strings.HasPrefix(listen, "unix:") || filepath.IsAbs(listen) {
		path := strings.TrimPrefix(listen, "unix:")
		if !filepath.IsAbs(path) {
			return "", "", fmt.Errorf("api Unix socket path must be absolute")
		}
		return "unix", path, nil
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", "", fmt.Errorf("api listen address must be host:port or an absolute Unix socket path")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", "", fmt.Errorf("api listen port must be between 0 and 65535")
	}
	return "tcp", listen, nil
}
