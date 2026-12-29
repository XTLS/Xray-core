package xdrive

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestRedisTransport(t *testing.T) {
	endpoint := os.Getenv("XRAY_XDRIVE_REDIS_ENDPOINT")
	if endpoint == "" {
		t.Skip("set XRAY_XDRIVE_REDIS_ENDPOINT to use a disposable Redis instance")
	}
	secrets := []string{os.Getenv("XRAY_XDRIVE_REDIS_PASSWORD")}
	if user := os.Getenv("XRAY_XDRIVE_REDIS_USER"); user != "" {
		secrets = append([]string{user}, secrets...)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	config := &Config{
		Service: "db", RemoteFolder: newSessionID(), Secrets: secrets,
		Db:           &DBConfig{Endpoint: endpoint, Index: 1},
		SegmentBytes: 32768, PollIntervalMs: 10, MaxPollIntervalMs: 50,
	}
	settings := &internet.MemoryStreamConfig{ProtocolSettings: config}
	if os.Getenv("XRAY_XDRIVE_REDIS_PLAINTEXT") != "1" {
		settings.SecuritySettings = &tls.Config{UseSystemCa: true}
	}
	store, err := newDBStorage(settings, config)
	if err != nil {
		t.Fatal(err)
	}
	s := store.(*redisStorage)
	defer s.Close()
	defer func() {
		ids, err := s.List(ctx, streamsDir)
		if err != nil || len(ids) == 0 {
			t.Errorf("missing stream index: %v", err)
		}
		for _, id := range ids {
			if err := s.Delete(ctx, sessionPrefix(id.Name)); err != nil {
				t.Error(err)
			}
			for _, p := range []string{uplinkPrefix(id.Name), downlinkPrefix(id.Name)} {
				if names, err := s.listWAL(ctx, p, 0); err != nil || len(names) != 0 {
					t.Errorf("index cleanup: %v %v", names, err)
				}
			}
			if _, err := s.Get(ctx, objectName(downlinkPrefix(id.Name), 0, segSuffix)); err != errNotFound {
				t.Errorf("cleanup: %v", err)
			}
		}
		if err := s.client.Exec(ctx, "DEL", s.prefix+sessionsDir); err != nil {
			t.Error(err)
		}
	}()
	checkWALCursor(t, s)
	settings.OwnerCtx = ctx
	accepted := make(chan stat.Connection, 1)
	listener, err := Serve(ctx, net.LocalHostIP, 0, settings, func(_ context.Context, c stat.Connection) { accepted <- c })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := Dial(ctx, net.TCPDestination(net.AnyIP, 0), settings)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server stat.Connection
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer server.Close()
	deadline, _ := ctx.Deadline()
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)
	payload := bytes.Repeat([]byte{0, 1, 255, 92}, 65536)
	for _, pair := range [][2]stat.Connection{{client, server}, {server, client}} {
		if _, err := pair[0].Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(pair[1], got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("transfer failed: %v", err)
		}
	}
}
