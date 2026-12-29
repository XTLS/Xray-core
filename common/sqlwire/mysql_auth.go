package sqlwire

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"strconv"
	"strings"
)

const (
	mysqlNative = "mysql_native_password"
	mysqlSHA2   = "caching_sha2_password"
	mysqlSSL    = 1 << 11
	mysqlWithDB = 1 << 3
)

func mysqlToken(plugin, password string, seed []byte) ([]byte, error) {
	if len(seed) != 20 || (plugin != mysqlNative && plugin != mysqlSHA2) {
		return nil, errProtocol
	}
	var token, mask []byte
	if plugin == mysqlNative {
		first := sha1.Sum([]byte(password))
		second := sha1.Sum(first[:])
		sum := sha1.Sum(append(seed[:20:20], second[:]...))
		token, mask = first[:], sum[:]
	} else {
		first := sha256.Sum256([]byte(password))
		second := sha256.Sum256(first[:])
		sum := sha256.Sum256(append(second[:], seed...))
		token, mask = first[:], sum[:]
	}
	for i := range token {
		token[i] ^= mask[i]
	}
	return token, nil
}

func (m *mysql) login(ctx context.Context, c *Connector) error {
	user, password, database, secure := c.User, c.Password, c.Database, c.TLS
	for _, s := range []string{user, password, database} {
		if len(s) == 0 || len(s) >= mysqlControl || strings.IndexByte(s, 0) >= 0 {
			return errProtocol
		}
	}
	m.seq = 0
	p, err := m.mysqlRead(mysqlControl)
	if err != nil {
		return err
	}
	// The initial ERR predates capability negotiation and has no SQLSTATE.
	if p[0] == 0xff && len(p) >= 3 {
		return &ServerError{Code: strconv.Itoa(int(mysqlLE.Uint16(p[1:])))}
	}
	if p[0] != 10 {
		return errProtocol
	}
	// HandshakeV10 after the server version starts with the connection ID.
	_, h, ok := bytes.Cut(p[1:], []byte{0})
	if !ok || len(h) < 44 || h[12] != 0 || h[20] != 21 || h[43] != 0 {
		return errProtocol
	}
	caps := uint32(mysqlLE.Uint16(h[13:])) | uint32(mysqlLE.Uint16(h[18:]))<<16
	// LONG_PASSWORD, LONG_FLAG, PROTOCOL_41, SECURE_CONNECTION, PLUGIN_AUTH.
	flags := uint32(1 | 1<<2 | 1<<9 | 1<<15 | 1<<19 | mysqlWithDB)
	if secure != nil {
		flags |= mysqlSSL
	}
	if caps&flags != flags {
		return errProtocol
	}
	plugin := strings.TrimSuffix(string(h[44:]), "\x00")
	// The greeting names the server default, not necessarily this account's
	// plugin. Offer SHA-2 when unknown; an explicit switch must be supported.
	if plugin != mysqlNative && plugin != mysqlSHA2 {
		plugin = mysqlSHA2
	}
	seed := append(h[4:12:12], h[31:43]...)
	token, err := mysqlToken(plugin, password, seed)
	if err != nil {
		return err
	}

	resp := make([]byte, 32)
	mysqlLE.PutUint32(resp, flags)
	mysqlLE.PutUint32(resp[4:], maxFrame)
	resp[8] = 45 // utf8mb4_general_ci
	if secure != nil {
		if err := m.mysqlWrite(resp); err != nil {
			return err
		}
		if err := m.startTLS(ctx, c); err != nil {
			return err
		}
	}
	resp = append(resp, user...)
	resp = append(resp, 0, byte(len(token)))
	resp = append(resp, token...)
	resp = append(append(resp, database...), 0)
	resp = append(resp, plugin...)
	if err := m.mysqlWrite(append(resp, 0)); err != nil {
		return err
	}

	p, err = m.mysqlReply(mysqlControl)
	if err != nil {
		return err
	}
	if p[0] == 0xfe {
		name, challenge, ok := bytes.Cut(p[1:], []byte{0})
		if !ok {
			return errProtocol
		}
		if len(challenge) == 21 && challenge[20] == 0 {
			challenge = challenge[:20]
		}
		plugin = string(name)
		token, err = mysqlToken(plugin, password, challenge)
		if err != nil {
			return err
		}
		if err := m.mysqlWrite(token); err != nil {
			return err
		}
		p, err = m.mysqlReply(mysqlControl)
		if err != nil {
			return err
		}
	}
	if plugin == mysqlSHA2 && len(p) == 2 && p[0] == 1 {
		switch p[1] {
		case 3: // Fast authentication succeeded; final OK follows.
		case 4:
			if secure == nil {
				return errProtocol
			}
			if err := m.mysqlWrite(append([]byte(password), 0)); err != nil {
				return err
			}
		default:
			return errProtocol
		}
		p, err = m.mysqlReply(mysqlControl)
		if err != nil {
			return err
		}
	}
	return mysqlOK(p)
}
