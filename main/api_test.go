package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/core"
)

func TestAPICommand(t *testing.T) {
	if os.Getenv("XRAY_TEST_API_COMMAND") == "1" {
		delimiter := slices.Index(os.Args, "--")
		os.Args = append([]string{os.Args[0]}, os.Args[delimiter+1:]...)
		main()
		return
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer cli-test" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintln(w, `{"error":{"code":"unauthorized","message":"test token required"}}`)
			return
		}
		switch r.URL.Path {
		case "/v1/ws/routing":
			upgrader := websocket.Upgrader{}
			sock, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer sock.Close()
			_ = sock.WriteJSON(map[string]string{"ruleTag": "live"})
			_ = sock.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{
				"method": r.Method,
				"path":   r.URL.EscapedPath(),
				"query":  r.URL.RawQuery,
			})
		}
	}))
	defer server.Close()
	t.Setenv("XRAY_API_SERVER", server.URL)
	t.Setenv("XRAY_API_TOKEN", "cli-test")
	for _, tc := range []struct {
		name string
		args []string
		want string
		code int
	}{
		{"status via environment", []string{"--json", "status"}, `"path":"/v1/system/status"`, 0},
		{"flags after command", []string{"users", "list", "my/tag", "--email", "user+test@example.org", "--json"}, `"query":"email=user%2Btest%40example.org"`, 0},
		{"encoded path", []string{"users", "rm", "my/tag", "user/with/slash", "--json"}, `"path":"/v1/inbounds/my%2Ftag/users/user%2Fwith%2Fslash"`, 0},
		{"token override", []string{"--json", "status", "--token=bad"}, `"code":"unauthorized"`, 1},
		{"switch default", []string{"outbounds", "default", "direct", "--json"}, `"method":"PUT"`, 0},
		{"raw body from stdin", []string{"raw", "post", "/v1/raw?custom=1", "-", "--json"}, `"path":"/v1/raw"`, 0},
		{"routing watch", []string{"rules", "watch", "--json"}, `{"ruleTag":"live"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runAPICommand(t, tc.code, tc.want, tc.args...)
		})
	}
	t.Run("Unix socket", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("requires Unix socket support")
		}
		dir, err := os.MkdirTemp("", "xcli")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		socket := filepath.Join(dir, "api.sock")
		instance, err := core.StartInstance("json", fmt.Appendf(nil, `{"api":{"listen":%q,"token":"cli-test"}}`, socket))
		if err != nil {
			t.Fatal(err)
		}
		defer instance.Close()
		runAPICommand(t, 0, core.Version(), "--server", "unix:"+socket, "--json", "version")
	})
}

func runAPICommand(t *testing.T, code int, want string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestAPICommand$", "--", "api"}, args...)...)
	cmd.Env = append(os.Environ(), "XRAY_TEST_API_COMMAND=1")
	cmd.Stdin = strings.NewReader("{}")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code || !json.Valid(output) || !bytes.Contains(output, []byte(want)) {
		t.Fatalf("API CLI returned %v, stdout=%q stderr=%q", err, output, &stderr)
	}
}
