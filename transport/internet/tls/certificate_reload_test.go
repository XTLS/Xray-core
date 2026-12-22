package tls

import (
	"bytes"
	"context"
	"crypto"
	gotls "crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"golang.org/x/crypto/ocsp"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

func reloadTestCertificate(t *testing.T, usage Certificate_Usage, names ...string) *Certificate {
	t.Helper()
	ct, err := cert.Generate(nil, cert.Authority(usage == Certificate_AUTHORITY_ISSUE),
		cert.KeyUsage(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign), cert.DNSNames(names...))
	if err != nil {
		t.Fatal(err)
	}
	entry := ParseCertificate(ct)
	entry.Usage = usage
	return entry
}

func writeReloadTestFiles(t *testing.T, entry, contents *Certificate) {
	t.Helper()
	if err := os.WriteFile(entry.CertificatePath, contents.Certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry.KeyPath, contents.Key, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitReloadTestCertificate(t *testing.T, config *gotls.Config, matches func(*gotls.Certificate) bool) *gotls.Certificate {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		pair, err := config.GetCertificate(&gotls.ClientHelloInfo{ServerName: "localhost"})
		if err != nil {
			t.Fatal(err)
		}
		if matches(pair) {
			return pair
		}
		if time.Now().After(deadline) {
			t.Fatal("certificate was not refreshed")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStaticCertificateConcurrent(t *testing.T) {
	entry := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	config := (&Config{Certificate: []*Certificate{entry}}).GetTLSConfig()
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 100 {
				pair, err := config.GetCertificate(&gotls.ClientHelloInfo{ServerName: "localhost"})
				if err != nil || pair == nil || len(pair.Certificate) == 0 {
					t.Errorf("invalid certificate %v", err)
					return
				}
				_ = config.Clone()
			}
		})
	}
	workers.Wait()
}

func TestCertificateReloadMultipleConfigs(t *testing.T) {
	first := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	second := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	originalCert, originalKey := bytes.Clone(first.Certificate), bytes.Clone(first.Key)
	dir := t.TempDir()
	first.CertificatePath, first.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeReloadTestFiles(t, first, second)
	input := &Config{Certificate: []*Certificate{first}}
	configs := make([]*gotls.Config, 4)
	var workers sync.WaitGroup
	for i := range configs {
		workers.Go(func() { configs[i] = input.GetTLSConfig() })
	}
	workers.Wait()
	want, err := gotls.X509KeyPair(second.Certificate, second.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range configs {
		waitReloadTestCertificate(t, config, func(pair *gotls.Certificate) bool {
			return bytes.Equal(pair.Certificate[0], want.Certificate[0])
		})
	}
	if !bytes.Equal(first.Certificate, originalCert) || !bytes.Equal(first.Key, originalKey) {
		t.Fatal("caller-owned certificate changed")
	}
}

func TestCertificateReloadRetry(t *testing.T) {
	for _, usage := range []Certificate_Usage{Certificate_ENCIPHERMENT, Certificate_AUTHORITY_ISSUE} {
		t.Run(usage.String(), func(t *testing.T) {
			first := reloadTestCertificate(t, usage, "localhost")
			second := reloadTestCertificate(t, usage, "localhost")
			dir := t.TempDir()
			first.CertificatePath, first.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			first.OneTimeLoading = true
			source := (&Config{Certificate: []*Certificate{first}}).certificateSources(usage)[0]
			original := source.current.Load()
			for _, unchanged := range []*Certificate{
				first,
				{Certificate: []byte("incomplete"), Key: second.Key},
				{Certificate: second.Certificate, Key: first.Key},
			} {
				writeReloadTestFiles(t, first, unchanged)
				source.refresh(false)
				if source.current.Load() != original {
					t.Fatal("unchanged or invalid files replaced the last good version")
				}
			}
			writeReloadTestFiles(t, first, second)
			source.refresh(false)
			if !bytes.Equal(source.current.Load().raw.Certificate, second.Certificate) {
				t.Fatal("valid renewal was not retried")
			}
		})
	}
}

func TestCertificateRefreshScheduling(t *testing.T) {
	for _, oneTime := range []bool{false, true} {
		t.Run(fmt.Sprint(oneTime), func(t *testing.T) {
			first := reloadTestCertificate(t, Certificate_AUTHORITY_ISSUE)
			second := reloadTestCertificate(t, Certificate_AUTHORITY_ISSUE)
			dir := t.TempDir()
			first.CertificatePath, first.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			first.OcspStapling, first.OneTimeLoading = 1, oneTime
			writeReloadTestFiles(t, first, first)
			synctest.Test(t, func(t *testing.T) {
				source := (&Config{Certificate: []*Certificate{first}}).certificateSources(first.Usage)[0]
				synctest.Wait()
				original := source.current.Load()
				if err := os.Remove(first.KeyPath); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if source.current.Load() != original {
					t.Fatal("missing file changed the current certificate")
				}
				writeReloadTestFiles(t, first, second)
				time.Sleep(2 * time.Second)
				synctest.Wait()
				changed := source.current.Load() != original
				if changed == oneTime {
					t.Errorf("OneTimeLoading=%v, certificate changed=%v", oneTime, changed)
				}
				runtime.KeepAlive(source)
				source = nil
				runtime.GC()
				time.Sleep(2 * time.Second)
				synctest.Wait()
			})
		})
	}
}

func TestUnusedCertificateSourceCollected(t *testing.T) {
	entry := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	dir := t.TempDir()
	entry.CertificatePath, entry.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeReloadTestFiles(t, entry, entry)
	var ref weak.Pointer[certificateSource]
	func() {
		source := (&Config{Certificate: []*Certificate{entry}}).certificateSources(entry.Usage)[0]
		ref = weak.Make(source)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for ref.Value() != nil {
		runtime.GC()
		if time.Now().After(deadline) {
			t.Fatal("refresh timer retained an unused certificate source")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCertificateOCSPImmutable(t *testing.T) {
	ca, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
	var staple []byte
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/issuer" {
			_, _ = w.Write(ca.Certificate)
			return
		}
		<-gate
		_, _ = w.Write(staple)
	}))
	defer server.Close()
	defer release()
	leaf, _ := cert.MustGenerate(ca, cert.DNSNames("localhost"), func(c *x509.Certificate) {
		c.OCSPServer = []string{server.URL}
		c.IssuingCertificateURL = []string{server.URL + "/issuer"}
	})
	issuer, err := x509.ParseCertificate(ca.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := x509.ParsePKCS8PrivateKey(ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := x509.ParseCertificate(leaf.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	staple, err = ocsp.CreateResponse(issuer, issuer, ocsp.Response{
		Status: ocsp.Good, SerialNumber: issued.SerialNumber, ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour),
	}, signer.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	entry := ParseCertificate(leaf)
	entry.OcspStapling = 3600
	config := (&Config{Certificate: []*Certificate{entry}}).GetTLSConfig()
	old, err := config.GetCertificate(&gotls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	release()
	current := waitReloadTestCertificate(t, config, func(pair *gotls.Certificate) bool {
		// Reading the old result detects a concurrent in-place OCSP update.
		if len(old.OCSPStaple) != 0 {
			t.Fatal("previously returned certificate changed")
		}
		return bytes.Equal(pair.OCSPStaple, staple)
	})
	if current == old || !bytes.Equal(current.Certificate[0], old.Certificate[0]) {
		t.Fatal("OCSP update must publish a new copy of the same certificate")
	}
}

func TestCertificateOCSPFailureAndRenewal(t *testing.T) {
	first := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	second := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	dir := t.TempDir()
	first.CertificatePath, first.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeReloadTestFiles(t, first, first)
	// Neither certificate has an OCSP URL, so stapling fails without network I/O.
	pair := loadKeyPair(first)
	pair.OCSPStaple = []byte("previous staple")
	source := &certificateSource{certPath: first.CertificatePath, keyPath: first.KeyPath}
	original := &certificateVersion{raw: first, pair: pair}
	source.current.Store(original)
	source.refresh(true)
	if source.current.Load() != original {
		t.Fatal("OCSP failure discarded the last valid version")
	}
	writeReloadTestFiles(t, first, second)
	source.refresh(true)
	current := source.current.Load()
	if current == original || !bytes.Equal(current.raw.Certificate, second.Certificate) || len(current.pair.OCSPStaple) != 0 {
		t.Fatal("renewed certificate inherited the previous certificate's OCSP staple")
	}
	if string(original.pair.OCSPStaple) != "previous staple" {
		t.Fatal("renewal changed the previous certificate's OCSP staple")
	}
}

func TestCertificateIssuingConcurrentClone(t *testing.T) {
	entry := reloadTestCertificate(t, Certificate_AUTHORITY_ISSUE)
	config := (&Config{Certificate: []*Certificate{entry}}).GetTLSConfig()
	var workers sync.WaitGroup
	for i := range 8 {
		workers.Go(func() {
			for j := range 8 {
				pair, err := config.GetCertificate(&gotls.ClientHelloInfo{ServerName: fmt.Sprintf("name%d.example", i*8+j)})
				if err != nil || pair == nil {
					t.Errorf("issuance failed %v", err)
					return
				}
				_ = config.Clone()
			}
		})
	}
	workers.Wait()
	if len(config.Certificates) != 0 {
		t.Fatal("issuance changed live TLS config fields")
	}
}

func TestCertificateIssuingReload(t *testing.T) {
	first := reloadTestCertificate(t, Certificate_AUTHORITY_ISSUE)
	second := reloadTestCertificate(t, Certificate_AUTHORITY_ISSUE)
	dir := t.TempDir()
	first.CertificatePath, first.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	first.BuildChain, first.OneTimeLoading = true, true
	sources := (&Config{Certificate: []*Certificate{first}}).certificateSources(first.Usage)
	get := getGetCertificateFunc(sources)
	hello := &gotls.ClientHelloInfo{ServerName: "localhost"}
	old, err := get(hello)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := get(hello)
	if err != nil || cached != old {
		t.Fatal("valid issued certificate was not cached")
	}
	writeReloadTestFiles(t, first, second)
	sources[0].refresh(false)
	current, err := get(hello)
	if err != nil {
		t.Fatal(err)
	}
	want, err := gotls.X509KeyPair(second.Certificate, second.Key)
	if err != nil {
		t.Fatal(err)
	}
	if current == old || len(current.Certificate) != 2 || !bytes.Equal(current.Certificate[1], want.Certificate[0]) {
		t.Fatal("issuer renewal did not invalidate the cache and rebuild the chain")
	}
	if err := current.Leaf.CheckSignatureFrom(want.Leaf); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(old.Certificate[1], current.Certificate[1]) {
		t.Fatal("old issued chain changed")
	}
}

func TestCertificateIssuingExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ca, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign), cert.NotAfter(time.Now().Add(24*time.Hour)))
		entry := ParseCertificate(ca)
		entry.Usage = Certificate_AUTHORITY_ISSUE
		config := (&Config{Certificate: []*Certificate{entry}}).GetTLSConfig()
		hello := &gotls.ClientHelloInfo{ServerName: "localhost"}
		old, err := config.GetCertificate(hello)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		current, err := config.GetCertificate(hello)
		if err != nil || current == old || !current.Leaf.NotAfter.After(time.Now()) {
			t.Fatal("expiring issued certificate was reused")
		}
	})
}

func TestCertificateSelection(t *testing.T) {
	first := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "first.example")
	second := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "*.example.org")
	for _, reject := range []bool{false, true} {
		config := (&Config{Certificate: []*Certificate{first, second}, RejectUnknownSni: reject}).GetTLSConfig()
		for _, name := range []string{"first.example", "WWW.EXAMPLE.ORG"} {
			pair, err := config.GetCertificate(&gotls.ClientHelloInfo{ServerName: name})
			if err != nil || pair == nil {
				t.Fatalf("selection for %s failed %v", name, err)
			}
			want := "first.example"
			if name == "WWW.EXAMPLE.ORG" {
				want = "www.example.org"
			}
			if err := pair.Leaf.VerifyHostname(want); err != nil {
				t.Fatal(err)
			}
		}
		_, err := config.GetCertificate(&gotls.ClientHelloInfo{ServerName: "unknown.test"})
		if (err != nil) != reject {
			t.Fatalf("RejectUnknownSNI=%v, error=%v", reject, err)
		}
	}
}

func TestCertificateReloadHandshake(t *testing.T) {
	first := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	second := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	dir := t.TempDir()
	first.CertificatePath, first.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeReloadTestFiles(t, first, second)
	config := (&Config{Certificate: []*Certificate{first}, RejectUnknownSni: true}).GetTLSConfig()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(second.Certificate)
	want, err := gotls.X509KeyPair(second.Certificate, second.Key)
	if err != nil {
		t.Fatal(err)
	}
	waitReloadTestCertificate(t, config, func(pair *gotls.Certificate) bool {
		return bytes.Equal(pair.Certificate[0], want.Certificate[0])
	})
	for _, version := range []uint16{gotls.VersionTLS12, gotls.VersionTLS13} {
		t.Run(gotls.VersionName(version), func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- gotls.Server(server, config.Clone()).HandshakeContext(ctx) }()
			conn := gotls.Client(client, &gotls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: version, MaxVersion: version})
			if err := conn.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCertificateStartupRecovery(t *testing.T) {
	for _, files := range []string{"both", "certificate", "key"} {
		t.Run(files, func(t *testing.T) {
			t.Parallel()
			first := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "first.example")
			other := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "other.example")
			initial := &Certificate{Certificate: first.Certificate, Key: other.Key, OcspStapling: 1}
			dir := t.TempDir()
			if files != "key" {
				initial.CertificatePath = filepath.Join(dir, "cert.pem")
				if err := os.WriteFile(initial.CertificatePath, initial.Certificate, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if files != "certificate" {
				initial.KeyPath = filepath.Join(dir, "key.pem")
				if err := os.WriteFile(initial.KeyPath, initial.Key, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fallback := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "fallback.example")
			want := first
			if files == "certificate" {
				want = other
			}
			name := loadKeyPair(want).Leaf.DNSNames[0]
			hello := &gotls.ClientHelloInfo{ServerName: name}
			config := (&Config{Certificate: []*Certificate{initial}, RejectUnknownSni: true}).GetTLSConfig()
			withFallback := (&Config{Certificate: []*Certificate{initial, fallback}}).GetTLSConfig()
			if pair, err := config.GetCertificate(hello); err == nil || pair != nil {
				t.Fatal("unexpected certificate for mismatched initial files")
			}
			if pair, err := withFallback.GetCertificate(hello); err != nil || pair.Leaf.VerifyHostname("fallback.example") != nil {
				t.Fatalf("valid fallback unavailable: %v", err)
			}
			if files == "certificate" {
				if err := os.WriteFile(initial.CertificatePath, want.Certificate, 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(initial.KeyPath, want.Key, 0o600); err != nil {
				t.Fatal(err)
			}
			for _, cfg := range []*gotls.Config{config, withFallback} {
				deadline := time.Now().Add(3 * time.Second)
				for {
					pair, err := cfg.GetCertificate(hello)
					if err == nil && pair.Leaf.VerifyHostname(name) == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("still missing %s after repair: %v", name, err)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		})
	}
}

func TestCertificateOCSPResponderFailure(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "response unavailable")
			}))
			defer server.Close()
			ca, _ := cert.MustGenerate(nil, cert.Authority(true), cert.KeyUsage(x509.KeyUsageCertSign))
			leaf, _ := cert.MustGenerate(ca, cert.DNSNames("localhost"), func(c *x509.Certificate) {
				c.OCSPServer = []string{server.URL}
			})
			entry := ParseCertificate(leaf)
			parent, _ := ca.ToPEM()
			entry.Certificate = append(entry.Certificate, parent...)
			entry.OneTimeLoading = true
			source := (&Config{Certificate: []*Certificate{entry}}).certificateSources(entry.Usage)[0]
			old := source.current.Load()
			source.refresh(true)
			if source.current.Load() != old {
				t.Error("responder error published as an OCSP staple")
			}
		})
	}
}

func TestCertificateConcurrentRenewal(t *testing.T) {
	first := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	second := reloadTestCertificate(t, Certificate_ENCIPHERMENT, "localhost")
	dir := t.TempDir()
	first.CertificatePath, first.KeyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	first.OneTimeLoading = true
	sources := (&Config{Certificate: []*Certificate{first}}).certificateSources(first.Usage)
	get := getNewGetCertificateFunc(sources, true)
	hello := &gotls.ClientHelloInfo{ServerName: "localhost"}
	old, err := get(hello)
	if err != nil {
		t.Fatal(err)
	}
	want := loadKeyPair(second)
	var workers sync.WaitGroup
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); workers.Wait() })
	for range 4 {
		workers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				pair, err := get(hello)
				if err != nil || pair == nil ||
					(!bytes.Equal(pair.Certificate[0], old.Leaf.Raw) && !bytes.Equal(pair.Certificate[0], want.Leaf.Raw)) ||
					!bytes.Equal(pair.Leaf.Raw, pair.Certificate[0]) {
					t.Errorf("inconsistent certificate during renewal: %v", err)
					return
				}
			}
		})
	}
	rotations := []struct {
		entry *Certificate
		der   []byte
	}{{second, want.Leaf.Raw}, {first, old.Leaf.Raw}}
	for range 8 {
		for _, replacement := range rotations {
			writeReloadTestFiles(t, first, replacement.entry)
			sources[0].refresh(false)
			current, err := get(hello)
			if err != nil || !bytes.Equal(current.Leaf.Raw, replacement.der) {
				t.Fatalf("renewal returned unexpected certificate: %v", err)
			}
		}
	}
}
