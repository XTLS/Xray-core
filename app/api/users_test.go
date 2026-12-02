package api

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	vless "github.com/xtls/xray-core/proxy/vless/inbound"
	vmess "github.com/xtls/xray-core/proxy/vmess/inbound"
	"github.com/xtls/xray-core/proxy/wireguard"
)

func TestAPINativeUserConfigs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings interface{}
		fields   string
		flow     string
	}{
		{"VLESS", &vless.Config{UserFlow: "xtls-rprx-vision"}, `"id":"secret-id"`, "xtls-rprx-vision"},
		{"VMess", &vmess.Config{}, `"id":"secret-id"`, ""},
		{"Trojan", &trojan.ServerConfig{}, `"password":"secret-password"`, ""},
		{"Shadowsocks", &shadowsocks.ServerConfig{}, `"method":"aes-128-gcm","password":"secret-password"`, ""},
		{"Shadowsocks 2022", &shadowsocks_2022.MultiUserServerConfig{}, `"password":"c2l4dGVlbi1ieXRlLWtleQ=="`, ""},
		{"Hysteria", &hysteria.ServerConfig{}, `"auth":"secret-password"`, ""},
		{"MASQUE", &masque.ServerConfig{}, `"pass":"secret-password"`, ""},
		{"WireGuard", &wireguard.DeviceConfig{}, `"publicKey":"0102030405060708010203040506070801020304050607080102030405060708","preSharedKey":"0203040506070801020304050607080102030405060708010203040506070801"`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(`{"email":"some@example.org","level":3,` + tc.fields + "}")
			user, err := buildUser(tc.settings, raw)
			if err != nil {
				t.Fatal(err.Message)
			}
			if user.Account == nil {
				t.Fatal("native user did not build an account")
			}
			want := userSummary{Email: "some@example.org", Level: 3, Flow: tc.flow}
			if got := summarizeUser(user); got != want {
				t.Fatalf("summary = %+v, want %+v", got, want)
			}
			if _, err := buildUser(tc.settings, json.RawMessage(`null`)); err == nil {
				t.Fatal("null user accepted")
			}
		})
	}
}
