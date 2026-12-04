package splithttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/net/http2"
)

func TestH2PacketReplay(t *testing.T) {
	data := bytes.Repeat([]byte("replay"), 11000)
	payload := buf.MergeBytes(nil, data)
	var replayed atomic.Bool
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != "POST" || r.ContentLength != int64(len(data)) {
			t.Errorf("unexpected request %s %s length=%d", r.Proto, r.Method, r.ContentLength)
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(b, data) {
			t.Errorf("invalid payload %d, err=%v", len(b), err)
		}
		if r.URL.Path != "/replayed" {
			http.Redirect(w, r, "/replayed", http.StatusTemporaryRedirect)
		} else {
			replayed.Store(true)
		}
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	tr := &http2.Transport{TLSClientConfig: s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	defer tr.CloseIdleConnections()
	c := &DefaultDialerClient{transportConfig: &Config{}, client: &http.Client{Transport: tr}}
	if err := c.PostPacket(context.Background(), s.URL+"/", "session", "0", payload); err != nil {
		t.Fatal(err)
	}
	if !replayed.Load() {
		t.Fatal("redirect was not followed")
	}
}

func TestH2PacketFrameSize(t *testing.T) {
	data := bytes.Repeat([]byte("packet"), 50000)
	p := newReplayPacket(buf.MergeBytes(nil, data))
	defer p.release()
	r, err := p.open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	dst := make([]byte, len(data))
	for offset := 0; offset < len(data); {
		n, err := r.Read(dst[offset:])
		if n == 0 || n > 16<<10 || (err != nil && err != io.EOF) {
			t.Fatalf("read %d bytes, err=%v", n, err)
		}
		offset += n
	}
	if !bytes.Equal(dst, data) {
		t.Fatal("short reads changed the payload")
	}
}

func TestH2PacketReaders(t *testing.T) {
	data := bytes.Repeat([]byte("overlapping-readers"), 2048)
	payload := buf.MergeBytes(nil, data)
	p := newReplayPacket(payload)
	a, _ := p.open()
	prefix := make([]byte, buf.Size+1)
	if _, err := io.ReadFull(a, prefix); err != nil || !bytes.Equal(prefix, data[:len(prefix)]) {
		t.Fatal("bad prefix", err)
	}
	b, _ := p.open()
	p.release() // RoundTrip may return before the transport closes either body.
	var wg sync.WaitGroup
	for i, r := range []io.ReadCloser{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			want := data
			if i == 0 {
				want = data[len(prefix):]
			}
			v, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(v, want) {
				t.Errorf("reader %d got %d bytes, err=%v", i, len(v), err)
			}
			r.Close()
			r.Close()
		}()
	}
	wg.Wait()
	if _, err := p.open(); err != io.ErrClosedPipe {
		t.Fatal("reopened released packet")
	}
	for _, b := range payload {
		if b != nil {
			t.Fatal("buffer still held")
		}
	}
}

func BenchmarkPacketBody(b *testing.B) {
	input := bytes.Repeat([]byte{1}, 1000000)
	for _, variant := range []string{"copy", "shared"} {
		b.Run(variant, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			scratch := make([]byte, 32<<10)
			for b.Loop() {
				payload := buf.MergeBytes(nil, input)
				var r io.ReadCloser
				var p *replayPacket
				if variant == "copy" {
					data := make([]byte, payload.Len())
					payload.Copy(data)
					buf.ReleaseMulti(payload)
					r = io.NopCloser(bytes.NewReader(data))
				} else {
					p = newReplayPacket(payload)
					r, _ = p.open()
				}
				for {
					_, err := r.Read(scratch)
					if err == io.EOF {
						break
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				r.Close()
				if p != nil {
					p.release()
				}
			}
		})
	}
}

func TestH2PacketCloseDuringRead(t *testing.T) {
	p := newReplayPacket(buf.MergeBytes(nil, bytes.Repeat([]byte{7}, 65536)))
	r, _ := p.open()
	p.release()
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, r); done <- err }()
	r.Close()
	if err := <-done; err != nil && err != io.ErrClosedPipe {
		t.Fatal(err)
	}
	if _, err := p.open(); err != io.ErrClosedPipe {
		t.Fatal("data still available after last close")
	}
}
