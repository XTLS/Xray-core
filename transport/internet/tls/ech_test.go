package tls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"golang.org/x/crypto/cryptobyte"
)

const (
	innerName = "inner.example.test"
	outerName = "public.example.test"
)

func testECHKey(t *testing.T) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	b.AddUint16(0xfe0d) // encrypted_client_hello
	b.AddUint16LengthPrefixed(func(c *cryptobyte.Builder) {
		c.AddUint8(1)     // config_id
		c.AddUint16(0x20) // DHKEM(X25519, HKDF-SHA256)
		c.AddUint16LengthPrefixed(func(p *cryptobyte.Builder) { p.AddBytes(key.PublicKey().Bytes()) })
		c.AddUint16(4)
		c.AddUint16(1) // HKDF-SHA256
		c.AddUint16(1) // AES-128-GCM
		c.AddUint8(0)  // maximum_name_length
		c.AddUint8LengthPrefixed(func(n *cryptobyte.Builder) { n.AddBytes([]byte(outerName)) })
		c.AddUint16(0) // extensions
	})
	config, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	list := append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
	return tls.EncryptedClientHelloKey{Config: config, PrivateKey: key.Bytes()}, list
}

func testECHResolver(t *testing.T, name string, list []byte) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		queries.Add(1)
		reply := new(dns.Msg).SetReply(m)
		if len(m.Question) != 1 || m.Question[0].Name != dns.Fqdn(name) || m.Question[0].Qtype != dns.TypeHTTPS {
			t.Errorf("unexpected ECH query: %v", m.Question)
			reply.Rcode = dns.RcodeRefused
		} else if list != nil {
			reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
				Hdr:      dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 300},
				Priority: 1, Target: ".", Value: []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: list}},
			}}}
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	addr := "udp://" + conn.LocalAddr().String()
	t.Cleanup(func() {
		GlobalECHConfigCache.Delete(ECHCacheKey(addr, name, nil))
		if err := server.Shutdown(); err != nil {
			conn.Close() // Unblock a pending start if setup failed before the first lookup.
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return addr, &queries
}

func TestECHDial(t *testing.T) {
	key, list := testECHKey(t)
	resolver, queries := testECHResolver(t, outerName, list)
	config := &Config{ServerName: innerName, EchConfigList: outerName + "+" + resolver}
	leaf, err := cert.Generate(nil, cert.DNSNames(innerName, outerName))
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(leaf.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.TLS.ECHAccepted || r.TLS.ServerName != innerName {
			t.Errorf("server ECH accepted=%v, SNI=%q", r.TLS.ECHAccepted, r.TLS.ServerName)
			http.Error(w, "ECH required", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{key}}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dial := func(cfg *tls.Config) error {
		cfg.RootCAs = roots
		cfg.NextProtos = []string{"http/1.1"}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
		resp, err := client.Get(server.URL)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent || !resp.TLS.ECHAccepted {
			t.Errorf("status %d, client ECH accepted=%v", resp.StatusCode, resp.TLS.ECHAccepted)
		}
		return nil
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if err := dial(config.GetTLSConfig()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := queries.Load(); got != 1 {
		t.Errorf("got %d HTTPS queries, want one shared lookup", got)
	}
	cache, ok := GlobalECHConfigCache.Load(ECHCacheKey(resolver, outerName, nil))
	if !ok {
		t.Fatal("ECH config cache not found")
	}
	if !cache.UpdateLock.TryLock() {
		t.Fatal("ECH config cache deadlock")
	}
	cache.UpdateLock.Unlock()
	if record := cache.configRecord.Load(); record == nil || !bytes.Equal(record.config, list) {
		t.Fatal("wrong cached ECH configuration")
	}

	// A valid ECH config for a different key must never fall back to plaintext SNI.
	wrongKey := config.GetTLSConfig()
	_, wrongKey.EncryptedClientHelloConfigList = testECHKey(t)
	var rejected *tls.ECHRejectionError
	if err := dial(wrongKey); !errors.As(err, &rejected) {
		t.Fatalf("want ECH rejection, got %v", err)
	}
}

func TestECHDialFail(t *testing.T) {
	resolver, queries := testECHResolver(t, innerName, nil)
	config := &Config{ServerName: innerName, EchConfigList: resolver}
	cfg := &tls.Config{ServerName: innerName}
	if err := ApplyECH(config, cfg); err == nil || queries.Load() != 1 {
		t.Fatal("expected a failed ECH lookup for an empty HTTPS answer")
	}
	if !bytes.Equal(cfg.EncryptedClientHelloConfigList, []byte{1, 1, 4, 5, 1, 4}) {
		t.Errorf("want invalid ECH config after failed lookup, got %v", cfg.EncryptedClientHelloConfigList)
	}
}
