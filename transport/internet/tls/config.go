package tls

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"maps"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/ocsp"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/crypto/x509roots/fallback/bundle"
)

var globalSessionCache = tls.NewLRUClientSessionCache(128)

// ParseCertificate converts a cert.Certificate to Certificate.
func ParseCertificate(c *cert.Certificate) *Certificate {
	if c != nil {
		certPEM, keyPEM := c.ToPEM()
		return &Certificate{
			Certificate: certPEM,
			Key:         keyPEM,
		}
	}
	return nil
}

func (c *Config) loadSelfCertPool() (*x509.CertPool, error) {
	root := x509.NewCertPool()
	for _, cert := range c.Certificate {
		if !root.AppendCertsFromPEM(cert.Certificate) {
			return nil, errors.New("failed to append cert")
		}
	}
	return root, nil
}

// BuildCertificates returns a snapshot. GetTLSConfig manages live certificate updates.
func (c *Config) BuildCertificates() []*tls.Certificate {
	certs := make([]*tls.Certificate, 0, len(c.Certificate))
	for _, entry := range c.Certificate {
		if entry.Usage == Certificate_ENCIPHERMENT {
			if pair := loadKeyPair(entry); pair != nil {
				certs = append(certs, pair)
			}
		}
	}
	return certs
}

func loadKeyPair(entry *Certificate) *tls.Certificate {
	pair, err := tls.X509KeyPair(entry.Certificate, entry.Key)
	if err != nil {
		errors.LogWarningInner(context.Background(), err, "ignoring invalid X509 key pair")
		return nil
	}
	return &pair
}

// Each TLS config tracks its own version. Never modify the input protobuf or
// a certificate that GetCertificate may have handed to a handshake.
type certificateSource struct {
	certPath, keyPath string
	current           atomic.Pointer[certificateVersion]
}

type certificateVersion struct {
	raw  *Certificate
	pair *tls.Certificate

	mu        sync.Mutex
	issued    map[string]*tls.Certificate
	nextSweep time.Time
}

func (c *Config) certificateSources(usage Certificate_Usage) []*certificateSource {
	var sources []*certificateSource
	for _, entry := range c.Certificate {
		if entry.Usage != usage {
			continue
		}
		src := &certificateSource{certPath: entry.CertificatePath, keyPath: entry.KeyPath}
		v := &certificateVersion{raw: entry}
		if usage == Certificate_ENCIPHERMENT {
			v.pair = loadKeyPair(entry)
			if v.pair == nil && (entry.OneTimeLoading || !src.hasFiles()) {
				continue
			}
		}
		src.current.Store(v)
		sources = append(sources, src)
		src.startRefresh(entry)
	}
	return sources
}

func (s *certificateSource) hasFiles() bool {
	return s.certPath != "" || s.keyPath != ""
}

func (s *certificateSource) startRefresh(e *Certificate) {
	staple := e.Usage == Certificate_ENCIPHERMENT && e.OcspStapling != 0
	if e.OneTimeLoading || (!s.hasFiles() && !staple) {
		return
	}
	interval := time.Hour
	if e.OcspStapling != 0 {
		interval = time.Duration(min(e.OcspStapling, uint64(math.MaxInt64/int64(time.Second)))) * time.Second
	}
	// A timer must not keep an unused TLS configuration and its keys alive.
	ref := weak.Make(s)
	var tick func()
	tick = func() {
		if src := ref.Value(); src != nil {
			src.refresh(staple)
			time.AfterFunc(interval, tick)
		}
	}
	go tick()
}

func readCertificateFile(path string, inline []byte) ([]byte, error) {
	if path == "" {
		return inline, nil
	}
	return filesystem.ReadCert(path)
}

func (s *certificateSource) reload(v *certificateVersion) *certificateVersion {
	certPEM, err := readCertificateFile(s.certPath, v.raw.Certificate)
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to read certificate")
		return v
	}
	keyPEM, err := readCertificateFile(s.keyPath, v.raw.Key)
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to read key")
		return v
	}
	if bytes.Equal(certPEM, v.raw.Certificate) && bytes.Equal(keyPEM, v.raw.Key) {
		return v
	}
	raw := &Certificate{Certificate: certPEM, Key: keyPEM, BuildChain: v.raw.BuildChain}
	pair := loadKeyPair(raw)
	if pair == nil {
		return v
	}
	return &certificateVersion{raw: raw, pair: pair}
}

func (s *certificateSource) refresh(staple bool) {
	current := s.current.Load()
	next := current
	if s.hasFiles() {
		next = s.reload(current)
	}
	if pair := next.pair; staple && pair != nil {
		if data, err := ocsp.GetOCSPForCert(pair.Certificate); err != nil {
			errors.LogWarningInner(context.Background(), err, "ignoring invalid OCSP")
		} else if !bytes.Equal(data, pair.OCSPStaple) {
			updated := *pair
			updated.OCSPStaple = data
			next = &certificateVersion{raw: next.raw, pair: &updated}
		}
	}
	if next != current {
		s.current.Store(next)
	}
}

func issueCertificate(rawCA *Certificate, domain string) (*tls.Certificate, error) {
	parent, err := cert.ParseCertificate(rawCA.Certificate, rawCA.Key)
	if err != nil {
		return nil, errors.New("failed to parse raw certificate").Base(err)
	}
	newCert, err := cert.Generate(parent, cert.CommonName(domain), cert.DNSNames(domain))
	if err != nil {
		return nil, errors.New("failed to generate new certificate for ", domain).Base(err)
	}
	newCertPEM, newKeyPEM := newCert.ToPEM()
	if rawCA.BuildChain {
		newCertPEM = bytes.Join([][]byte{newCertPEM, rawCA.Certificate}, []byte("\n"))
	}
	cert, err := tls.X509KeyPair(newCertPEM, newKeyPEM)
	return &cert, err
}

// The cache belongs to one CA version, so rotation also retires its issued keys.
func (v *certificateVersion) issue(domain string) (*tls.Certificate, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(2 * time.Minute)
	if pair := v.issued[domain]; pair != nil && pair.Leaf.NotAfter.After(cutoff) {
		return pair, nil
	}
	pair, err := issueCertificate(v.raw, domain)
	if err != nil {
		return nil, err
	}
	if v.issued == nil {
		v.issued = make(map[string]*tls.Certificate)
	}
	if !now.Before(v.nextSweep) {
		maps.DeleteFunc(v.issued, func(_ string, cached *tls.Certificate) bool {
			return !cached.Leaf.NotAfter.After(cutoff)
		})
		v.nextSweep = now.Add(time.Hour)
	}
	v.issued[domain] = pair
	errors.LogInfo(context.Background(), "new certificate for ", domain, " (expire on ", pair.Leaf.NotAfter.Format(time.RFC3339), ") issued")
	return pair, nil
}

func getGetCertificateFunc(ca []*certificateSource) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		for _, issuer := range ca {
			pair, err := issuer.current.Load().issue(hello.ServerName)
			if err == nil {
				return pair, nil
			}
			errors.LogInfoInner(context.Background(), err, "failed to issue new certificate for ", hello.ServerName)
		}
		return nil, errors.New("failed to create a new certificate for ", hello.ServerName)
	}
}

func getNewGetCertificateFunc(certs []*certificateSource, rejectUnknownSNI bool) func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		sni := strings.ToLower(hello.ServerName)
		gsni := "*"
		if index := strings.IndexByte(sni, '.'); index != -1 {
			gsni += sni[index:]
		}
		var fallback *tls.Certificate
		for _, src := range certs {
			keyPair := src.current.Load().pair
			if keyPair == nil {
				continue
			}
			if !rejectUnknownSNI && fallback == nil {
				if sni == "" || len(certs) == 1 {
					return keyPair, nil
				}
				fallback = keyPair
			}
			if keyPair.Leaf.Subject.CommonName == sni || keyPair.Leaf.Subject.CommonName == gsni {
				return keyPair, nil
			}
			for _, name := range keyPair.Leaf.DNSNames {
				if name == sni || name == gsni {
					return keyPair, nil
				}
			}
		}
		if fallback != nil {
			return fallback, nil
		}
		return nil, errNoCertificates
	}
}

func (c *Config) parseServerName() string {
	if IsFromMitm(c.ServerName) {
		return ""
	}
	return c.ServerName
}

func (r *RandCarrier) verifyPeerCert(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) (err error) {
	// extract x509 certificates from rawCerts (verifiedChains will be nil if InsecureSkipVerify is true)
	certs := make([]*x509.Certificate, len(rawCerts))
	for i, asn1Data := range rawCerts {
		certs[i], _ = x509.ParseCertificate(asn1Data)
	}
	if len(certs) == 0 {
		return errors.New("unexpected certs")
	}

	// directly return success if pinned cert is leaf
	// or replace RootCAs if pinned cert is CA (and can be used in VerifyPeerCertByName)
	CAs := r.RootCAs
	var verifyResult verifyResult
	var verifiedCert *x509.Certificate
	if r.PinnedPeerCertSha256 != nil {
		verifyResult, verifiedCert = verifyChain(certs, r.PinnedPeerCertSha256)
		switch verifyResult {
		case certNotFound:
			return errors.New("peer cert is unrecognized (against pinnedPeerCertSha256)")
		case foundLeaf:
			return nil
		case foundCA:
			CAs = x509.NewCertPool()
			CAs.AddCert(verifiedCert)
		default:
			panic("impossible pinnedPeerCertSha256 verify result")
		}
	}

	if r.VerifyPeerCertByName != nil { // RAW's Dial() may make it empty but not nil
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		for _, opts.DNSName = range r.VerifyPeerCertByName {
			if _, err := certs[0].Verify(opts); err == nil {
				return nil
			}
		}
		if verifyResult == foundCA {
			errors.New("peer cert is invalid (against pinned CA and verifyPeerCertByName)")
		}
		return errors.New("peer cert is invalid (against root CAs and verifyPeerCertByName)")
	}

	if verifyResult == foundCA { // if found CA, we need to verify here
		if len(r.Config.ServerName) == 0 {
			return errors.New("Pinning CA needs a valid ServerName")
		}
		opts := x509.VerifyOptions{
			Roots:         CAs,
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
			DNSName:       r.Config.ServerName,
		}
		for _, cert := range certs[1:] {
			opts.Intermediates.AddCert(cert)
		}
		if _, err := certs[0].Verify(opts); err == nil {
			return nil
		}
		return errors.New("peer cert is invalid (against pinned CA and serverName)")
	}

	return nil // r.PinnedPeerCertSha256==nil && r.verifyPeerCertByName==nil
}

type RandCarrier struct {
	Config               *tls.Config
	RootCAs              *x509.CertPool
	VerifyPeerCertByName []string
	PinnedPeerCertSha256 [][]byte
}

func (r *RandCarrier) Read(p []byte) (n int, err error) {
	return rand.Read(p)
}

// GetTLSConfig converts this Config into tls.Config.
func (c *Config) GetTLSConfig(opts ...Option) *tls.Config {
	root, err := c.getCertPool()
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to load system root certificate")
	}

	if c == nil {
		return &tls.Config{
			ClientSessionCache:     globalSessionCache,
			RootCAs:                root,
			SessionTicketsDisabled: true,
		}
	}

	randCarrier := &RandCarrier{
		RootCAs:              root,
		VerifyPeerCertByName: slices.Clone(c.VerifyPeerCertByName),
		PinnedPeerCertSha256: c.PinnedPeerCertSha256,
	}
	config := &tls.Config{
		Rand:                   randCarrier,
		ClientSessionCache:     globalSessionCache,
		RootCAs:                root,
		NextProtos:             slices.Clone(c.NextProtocol),
		SessionTicketsDisabled: !c.EnableSessionResumption,
		VerifyPeerCertificate:  randCarrier.verifyPeerCert,
	}
	randCarrier.Config = config
	if len(c.VerifyPeerCertByName) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.VerifyPeerCertByName = nil
	}
	if len(c.PinnedPeerCertSha256) > 0 {
		config.InsecureSkipVerify = true
	} else {
		randCarrier.PinnedPeerCertSha256 = nil
	}

	for _, opt := range opts {
		opt(config)
	}

	caCerts := c.certificateSources(Certificate_AUTHORITY_ISSUE)
	if len(caCerts) > 0 {
		config.GetCertificate = getGetCertificateFunc(caCerts)
	} else {
		config.GetCertificate = getNewGetCertificateFunc(c.certificateSources(Certificate_ENCIPHERMENT), c.RejectUnknownSni)
	}

	if sn := c.parseServerName(); len(sn) > 0 {
		config.ServerName = sn
	}

	if len(c.CurvePreferences) > 0 {
		config.CurvePreferences = ParseCurveName(c.CurvePreferences)
	}

	if len(config.NextProtos) == 0 {
		config.NextProtos = []string{"h2", "http/1.1"}
	}

	switch c.MinVersion {
	case "1.0":
		config.MinVersion = tls.VersionTLS10
	case "1.1":
		config.MinVersion = tls.VersionTLS11
	case "1.2":
		config.MinVersion = tls.VersionTLS12
	case "1.3":
		config.MinVersion = tls.VersionTLS13
	}

	switch c.MaxVersion {
	case "1.0":
		config.MaxVersion = tls.VersionTLS10
	case "1.1":
		config.MaxVersion = tls.VersionTLS11
	case "1.2":
		config.MaxVersion = tls.VersionTLS12
	case "1.3":
		config.MaxVersion = tls.VersionTLS13
	}

	if len(c.CipherSuites) > 0 {
		id := make(map[string]uint16)
		for _, s := range tls.CipherSuites() {
			id[s.Name] = s.ID
		}
		for _, s := range tls.InsecureCipherSuites() {
			id[s.Name] = s.ID
		}
		for n := range strings.SplitSeq(c.CipherSuites, ":") {
			n = strings.TrimSpace(n)
			if v, ok := id[n]; ok {
				config.CipherSuites = append(config.CipherSuites, v)
			}
		}
	}

	if len(c.MasterKeyLog) > 0 && c.MasterKeyLog != "none" {
		writer, err := os.OpenFile(c.MasterKeyLog, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "failed to open ", c.MasterKeyLog, " as master key log")
		} else {
			config.KeyLogWriter = writer
		}
	}
	if len(c.EchConfigList) > 0 || len(c.EchServerKeys) > 0 {
		err := ApplyECH(c, config)
		if err != nil {
			errors.LogError(context.Background(), err)
		}
	}

	return config
}

// Option for building TLS config.
type Option func(*tls.Config)

// WithDestination sets the server name in TLS config.
// Due to the incorrect structure of GetTLSConfig(), the config.ServerName will always be empty.
// So the real logic for SNI is:
// set it to dest -> overwrite it with servername(if it's len>0).
func WithDestination(dest net.Destination) Option {
	return func(config *tls.Config) {
		if config.ServerName == "" {
			config.ServerName = dest.Address.String()
		}
	}
}

func WithOverrideName(serverName string) Option {
	return func(config *tls.Config) {
		config.ServerName = serverName
	}
}

// WithNextProto sets the ALPN values in TLS config.
func WithNextProto(protocol ...string) Option {
	return func(config *tls.Config) {
		if len(config.NextProtos) == 0 {
			config.NextProtos = protocol
		}
	}
}

// ConfigFromStreamSettings fetches Config from stream settings. Nil if not found.
func ConfigFromStreamSettings(settings *internet.MemoryStreamConfig) *Config {
	if settings == nil {
		return nil
	}
	config, ok := settings.SecuritySettings.(*Config)
	if !ok {
		return nil
	}
	return config
}

var CurveMap = sync.OnceValue(func() map[string]tls.CurveID {
	CurveIDs := make(map[string]tls.CurveID)
	var mu sync.Mutex
	task.ParallelForN(math.MaxUint16+1, func(i int) error {
		curveID := tls.CurveID(i)
		if str := curveID.String(); !strings.HasPrefix(str, "CurveID(") {
			lower := strings.ToLower(str)
			mu.Lock()
			CurveIDs[lower] = curveID
			mu.Unlock()
		}
		return nil
	})
	return CurveIDs
})

func ParseCurveName(curveNames []string) []tls.CurveID {
	var curveIDs []tls.CurveID
	for _, name := range curveNames {
		if curveID, ok := CurveMap()[strings.ToLower(name)]; ok {
			curveIDs = append(curveIDs, curveID)
		} else {
			errors.LogWarning(context.Background(), "unsupported curve name: "+name)
		}
	}
	return curveIDs
}

func IsFromMitm(str string) bool {
	return strings.ToLower(str) == "frommitm"
}

type verifyResult int

const (
	certNotFound verifyResult = iota
	foundLeaf
	foundCA
)

func verifyChain(certs []*x509.Certificate, pinnedPeerCertSha256 [][]byte) (verifyResult, *x509.Certificate) {
	leafHash := GenerateCertHash(certs[0])
	for _, c := range pinnedPeerCertSha256 {
		if hmac.Equal(leafHash, c) {
			return foundLeaf, nil
		}
	}
	certs = certs[1:] // skip leaf
	for _, cert := range certs {
		certHash := GenerateCertHash(cert)
		for _, c := range pinnedPeerCertSha256 {
			if hmac.Equal(certHash, c) {
				if cert.IsCA {
					return foundCA, cert
				}
			}
		}
	}
	return certNotFound, nil
}

var bundleCertPool = sync.OnceValue(func() *x509.CertPool {
	pool := x509.NewCertPool()
	for r := range bundle.Roots() {
		cert, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			continue
		}
		if r.Constraint != nil {
			pool.AddCertWithConstraint(cert, r.Constraint)
		} else {
			pool.AddCert(cert)
		}
	}
	return pool
})

var systemCertPool = sync.OnceValue(func() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil {
		// use bundle cert pool as fallback
		pool = bundleCertPool()
	}
	return pool
})

// pool should not be modified directly, use CertPool.Clone() if needed.
func loadCA(useSystem bool) *x509.CertPool {
	var pool *x509.CertPool
	if useSystem {
		pool = systemCertPool()
	} else {
		pool = bundleCertPool()
	}
	return pool
}
