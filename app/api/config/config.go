package config

import (
	"fmt"
	"net"
	"os"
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
		_, _, _, err := ListenAddress(c.Listen)
		return err
	}
	return nil
}

// ListenAddress accepts host:port and absolute Unix socket paths, with an
// optional unix: prefix and a comma-separated octal socket mode.
func ListenAddress(listen string) (network, address string, mode os.FileMode, err error) {
	if strings.HasPrefix(listen, "unix:") || filepath.IsAbs(listen) {
		path, permissions, hasMode := strings.Cut(strings.TrimPrefix(listen, "unix:"), ",")
		if !filepath.IsAbs(path) {
			return "", "", 0, fmt.Errorf("api Unix socket path must be absolute")
		}
		mode = 0o600
		if hasMode {
			value, err := strconv.ParseUint(permissions, 8, 9)
			if err != nil {
				return "", "", 0, fmt.Errorf("api Unix socket mode must be octal between 0000 and 0777: %w", err)
			}
			mode = os.FileMode(value)
		}
		return "unix", path, mode, nil
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", "", 0, fmt.Errorf("api listen address must be host:port or an absolute Unix socket path")
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", "", 0, fmt.Errorf("api listen port must be between 0 and 65535")
	}
	return "tcp", listen, 0, nil
}
