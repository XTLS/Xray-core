package xdrive

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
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
	checkWALCursor(t, store)
}

func TestS3Cursor(t *testing.T) {
	var probes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		prefix := q.Get("prefix")
		if prefix == "xdrive/bad/" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<Error><Code>InvalidArgument</Code></Error>")
			return
		}
		if q.Has("start-after") {
			if q.Get("start-after") != prefix+"000000002" || q.Has("continuation-token") {
				t.Errorf("unexpected cursor: %v", q)
			}
			switch prefix {
			case "xdrive/denied/":
				w.WriteHeader(http.StatusForbidden)
				return
			case "xdrive/reject/":
				probes.Add(1)
				w.WriteHeader(http.StatusNotImplemented)
				return
			}
		}
		// Simulate a service ignoring StartAfter, with a second page.
		fmt.Fprint(w, "<ListBucketResult>")
		if !q.Has("continuation-token") {
			fmt.Fprintf(w, "<Contents><Key>%s000000001.seg</Key></Contents>", prefix)
			fmt.Fprint(w, "<IsTruncated>true</IsTruncated><NextContinuationToken>more</NextContinuationToken>")
		} else {
			fmt.Fprintf(w, "<Contents><Key>%s000000002.end</Key></Contents>", prefix)
		}
		fmt.Fprint(w, "</ListBucketResult>")
	}))
	defer server.Close()
	s, err := newS3Storage(&internet.MemoryStreamConfig{}, &Config{Endpoint: server.URL, Secrets: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.listWAL(t.Context(), "denied", 2); err == nil {
		t.Fatal("masked access denial")
	}
	if _, err := s.listWAL(t.Context(), "bad", 2); err == nil || s.noStartAfter.Load() {
		t.Fatal("failed fallback disabled cursor")
	}
	for _, prefix := range []string{"ignore", "reject", "reject"} {
		got, err := s.listWAL(t.Context(), prefix, 2)
		if err != nil || len(got) != 1 || got[0].Name != "000000002.end" {
			t.Fatalf("%s: %v, %v", prefix, got, err)
		}
	}
	if probes.Load() != 1 {
		t.Fatalf("unsupported cursor probed %d times", probes.Load())
	}
}
