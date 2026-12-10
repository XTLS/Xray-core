package xdrive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestTemplateDialFollowsContentHost(t *testing.T) {
	var uploaded atomic.Int32
	content := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/content" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		uploaded.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer content.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/upload" && r.Header.Get("Authorization") == "OAuth test-token":
			_ = json.NewEncoder(w).Encode(map[string]string{"href": content.URL + "/content"})
		case r.Method == http.MethodGet && r.URL.Path == "/list":
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			w.WriteHeader(http.StatusMisdirectedRequest)
		}
	}))
	defer api.Close()
	proxyDestination, err := net.ParseDestination("tcp:" + strings.TrimPrefix(api.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	settings := &internet.MemoryStreamConfig{ProtocolSettings: &Config{
		Service: "template", Secrets: []string{"test-token"},
		Template: fmt.Sprintf(`{
			"auth":{"type":"static","header":{"Authorization":"OAuth {secret0}"}},
			"put":{"url":%q,"hrefPath":"href","hrefMethod":"PUT"},
			"get":{"url":%q},
			"list":{"url":%q,"namesRegex":"\"name\":\"([^\"]+)\""},
			"delete":{"url":%q,"method":"DELETE"}
		}`, api.URL+"/upload", api.URL+"/download", api.URL+"/list", api.URL+"/delete"),
	}}
	conn, err := Dial(context.Background(), proxyDestination, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := uploaded.Load(); got != 1 {
		t.Fatalf("session announcement uploads at the content host: got %d, want 1", got)
	}
	front := &internet.MemoryStreamConfig{ProtocolSettings: settings.ProtocolSettings, Destination: &proxyDestination}
	frontConn, err := Dial(context.Background(), proxyDestination, front)
	if frontConn != nil {
		frontConn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "answered 421") {
		t.Fatalf("configured front should receive the upload: got %v, want HTTP 421", err)
	}
}
