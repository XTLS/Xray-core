package xdrive

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

func TestS3Transport(t *testing.T) {
	endpoint := os.Getenv("XRAY_XDRIVE_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set XRAY_XDRIVE_S3_ENDPOINT to a disposable bucket URL")
	}
	config := &Config{
		Service: "s3", Endpoint: endpoint, S3: &S3Config{Region: os.Getenv("XRAY_XDRIVE_S3_REGION"), Prefix: newSessionID()},
		Secrets:      []string{os.Getenv("XRAY_XDRIVE_S3_ACCESS_KEY"), os.Getenv("XRAY_XDRIVE_S3_SECRET_KEY")},
		SegmentBytes: 32768, PollIntervalMs: 10, MaxPollIntervalMs: 50,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	settings := &internet.MemoryStreamConfig{ProtocolSettings: config}
	store, err := newS3Storage(settings, config)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, dir := range []string{sessionsDir, streamsDir} {
			entries, err := store.List(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if err := store.Delete(ctx, dir+"/"+entry.Name); err != nil {
					t.Fatal(err)
				}
			}
		}
	}()
	checkTransport(t, ctx, settings)
}
