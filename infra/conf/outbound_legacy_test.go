package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
)

func TestOutboundLegacyNestedFormatRemoved(t *testing.T) {
	cases := []struct {
		name   string
		config Buildable
		input  string
	}{
		{"vless", new(VLessOutboundConfig), `{"vnext":[{"address":"example.com","port":443,"users":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none"}]}]}`},
		{"vmess", new(VMessOutboundConfig), `{"vnext":[{"address":"example.com","port":443,"users":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b"}]}]}`},
		{"shadowsocks", new(ShadowsocksClientConfig), `{"servers":[{"address":"example.com","port":8388,"method":"aes-128-gcm","password":"x"}]}`},
		{"socks", new(SocksClientConfig), `{"servers":[{"address":"example.com","port":1080}]}`},
		{"http", new(HTTPClientConfig), `{"servers":[{"address":"example.com","port":3128}]}`},
		{"trojan", new(TrojanClientConfig), `{"servers":[{"address":"example.com","port":443,"password":"x"}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := json.Unmarshal([]byte(c.input), c.config); err != nil {
				t.Fatal(err)
			}
			_, err := c.config.Build()
			if err == nil || !strings.Contains(err.Error(), "has been removed") {
				t.Fatalf("expected removed-feature error, got %v", err)
			}
		})
	}
}
