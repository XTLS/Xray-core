package sqlwire

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
)

func pgMAC(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

func (p *postgres) pgSCRAM(mechanisms []byte, password string) error {
	const mechanism = "SCRAM-SHA-256"
	found := false
	for len(mechanisms) > 1 {
		i := bytes.IndexByte(mechanisms, 0)
		if i <= 0 {
			return errProtocol
		}
		if string(mechanisms[:i]) == mechanism {
			found = true
		}
		mechanisms = mechanisms[i+1:]
	}
	if !found || len(mechanisms) != 1 || mechanisms[0] != 0 {
		return errProtocol
	}

	enc := base64.StdEncoding.Strict()
	var random [18]byte
	rand.Read(random[:])
	nonce := enc.EncodeToString(random[:])
	bare := "n=,r=" + nonce
	first := "n,," + bare
	initial := pgBE.AppendUint32([]byte(mechanism+"\x00"), uint32(len(first)))
	if err := p.pgSend('p', append(initial, first...)); err != nil {
		return err
	}
	code, data, err := p.pgAuth()
	if err != nil {
		return err
	}
	if code != 11 || len(data) > 4096 {
		return errProtocol
	}
	server := string(data)
	for i := range len(server) {
		if server[i] < '!' || server[i] > '~' {
			return errProtocol
		}
	}
	r, rest, ok := strings.Cut(server, ",")
	if !ok || !strings.HasPrefix(r, "r="+nonce) || len(r) <= len(nonce)+2 {
		return errProtocol
	}
	s, iter, ok := strings.Cut(rest, ",")
	if !ok || !strings.HasPrefix(s, "s=") || !strings.HasPrefix(iter, "i=") {
		return errProtocol
	}
	salt, err := enc.DecodeString(s[2:])
	if err != nil || len(salt) == 0 {
		return errProtocol
	}
	count, err := strconv.ParseUint(iter[2:], 10, 32)
	if err != nil || count == 0 || count > 1_000_000 || iter[2] == '0' {
		return errProtocol
	}

	// Passwords requiring SASLprep must already be normalized.
	salted, err := pbkdf2.Key(sha256.New, password, salt, int(count), sha256.Size)
	if err != nil {
		return errProtocol
	}
	final := "c=biws," + r
	auth := bare + "," + server + "," + final
	clientKey := pgMAC(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	proof := pgMAC(stored[:], auth)
	for i := range proof {
		proof[i] ^= clientKey[i]
	}
	if err := p.pgSend('p', []byte(final+",p="+enc.EncodeToString(proof))); err != nil {
		return err
	}
	code, data, err = p.pgAuth()
	if err != nil {
		return err
	}
	expected := pgMAC(pgMAC(salted, "Server Key"), auth)
	if code != 12 || !hmac.Equal(data, []byte("v="+enc.EncodeToString(expected))) {
		return errProtocol
	}
	return nil
}
