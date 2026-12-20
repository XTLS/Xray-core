package xmc

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"sync"
)

const (
	// passwordFingerprintDomain separates the fixed password-derived key from
	// the legacy RSA key derivation, which also seeds itself from the password.
	passwordFingerprintDomain = "xray.xmc.password-fingerprint.v1"
	// Every login runs this derivation once per process, not once per
	// connection: an unauthenticated peer opens connections too.
	passwordFingerprintIterations = 100_000
	passwordFingerprintKeySize    = sha256.Size
	// A fingerprint is an HMAC-SHA256 over the login transcript.
	passwordFingerprintSize = sha256.Size
)

// passwordFingerprintKeys caches the PBKDF2 output by the digest of the
// password, so the password itself is not retained in the cache key.
var passwordFingerprintKeys sync.Map

// derivePasswordFingerprintKey derives the fixed key both ends share from the
// pre-shared password. The derivation is deterministic, so the password never
// has to travel on the wire: each side computes the same key and proves it by
// authenticating the login transcript with HMAC-SHA256.
func derivePasswordFingerprintKey(password string) ([]byte, error) {
	cacheKey := sha256.Sum256([]byte(password))
	if cached, ok := passwordFingerprintKeys.Load(cacheKey); ok {
		return cached.([]byte), nil
	}

	key, err := pbkdf2.Key(
		sha256.New,
		password,
		[]byte(passwordFingerprintDomain),
		passwordFingerprintIterations,
		passwordFingerprintKeySize,
	)
	if err != nil {
		return nil, err
	}

	actual, _ := passwordFingerprintKeys.LoadOrStore(cacheKey, key)
	return actual.([]byte), nil
}

// passwordFingerprint authenticates transcript with the password-derived key.
// The transcript is the login challenge in the legacy RSA exchange, and can be
// the full handshake transcript in a later protocol version.
func passwordFingerprint(password string, transcript []byte) ([]byte, error) {
	key, err := derivePasswordFingerprintKey(password)
	if err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(passwordFingerprintDomain))
	mac.Write(transcript)
	return mac.Sum(nil), nil
}

// verifyPasswordFingerprint checks a peer's fingerprint in constant time.
func verifyPasswordFingerprint(password string, transcript, proof []byte) (bool, error) {
	if len(proof) != passwordFingerprintSize {
		return false, nil
	}

	expected, err := passwordFingerprint(password, transcript)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(expected, proof) == 1, nil
}
