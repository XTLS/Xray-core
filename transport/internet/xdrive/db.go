package xdrive

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xtls/xray-core/common/dbwire"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

type databaseEndpoint struct {
	*url.URL
	destination xnet.Destination
}

// Accept only an authority. Credentials, database and transport policy are
// configured separately and never parsed as driver options.
func dbEndpoint(raw string) (*databaseEndpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || strings.ContainsAny(raw, "?#%") || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("database endpoint must be postgres://host[:port], mysql://host[:port] or redis://host[:port]")
	}
	port := u.Port()
	switch u.Scheme {
	case "postgres":
		if port == "" {
			port = "5432"
		}
	case "redis":
		if port == "" {
			port = "6379"
		}
	case "mysql":
		if port == "" {
			port = "3306"
		}
	default:
		return nil, errors.New("unsupported database endpoint scheme")
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || (strings.ContainsAny(u.Host, "[]") && net.ParseIP(u.Hostname()) == nil) || (strings.Contains(u.Hostname(), ":") && !strings.HasPrefix(u.Host, "[")) {
		return nil, errors.New("invalid database endpoint")
	}
	u.Host = net.JoinHostPort(u.Hostname(), strconv.FormatUint(p, 10))
	return &databaseEndpoint{URL: u, destination: xnet.TCPDestination(xnet.ParseAddress(u.Hostname()), xnet.Port(p))}, nil
}

func newDBStorage(stream *internet.MemoryStreamConfig, config *Config) (backend, error) {
	u, n, err := parseDB(config)
	if err != nil {
		return nil, err
	}

	if stream == nil {
		stream = &internet.MemoryStreamConfig{}
	} else if front := stream.Destination; front != nil && front.Address == xnet.AnyIP && front.Port == 0 {
		// VLESS represents an omitted outbound address and port as 0.0.0.0:0.
		stream = new(*stream)
		stream.Destination = nil
	}
	connect := serviceDial(context.Background(), stream, func(_ context.Context, conn net.Conn, _ xnet.Destination) (net.Conn, error) {
		return conn, nil
	})
	dial := func(ctx context.Context) (net.Conn, error) { return connect(ctx, "tcp", u.Host) }
	postgres := u.Scheme == "postgres"
	var handshake func(context.Context, net.Conn) (net.Conn, error)
	if cfg := xtls.ConfigFromStreamSettings(stream); cfg != nil {

		secure := cfg.GetTLSConfig(xtls.WithDestination(u.destination))
		secure.NextProtos = nil
		if postgres {
			secure.NextProtos = []string{"postgresql"}
		}
		// The dialect determines when TLS starts. Xray owns SNI, trust and ALPN.
		handshake = func(ctx context.Context, raw net.Conn) (net.Conn, error) {
			client := xtls.Client(raw, secure).(xtls.Interface)
			if err := client.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			if postgres && client.NegotiatedProtocol() != "postgresql" {
				return nil, errors.New("PostgreSQL direct TLS requires postgresql ALPN")
			}
			return client, nil
		}
	} else if stream.SecurityType != "" || stream.SecuritySettings != nil {
		return nil, errors.New("database transport requires TLS or no security settings")
	}
	if u.Scheme == "redis" {
		client := dbwire.NewRedis(func(ctx context.Context) (net.Conn, error) {
			raw, err := dial(ctx)
			if err != nil || handshake == nil {
				return raw, err
			}
			conn, err := handshake(ctx, raw)
			if err != nil {
				raw.Close()
			}
			return conn, err
		}, config.Secrets, n.Index)
		return &redisStorage{client: client, prefix: "xdrive:{" + hex.EncodeToString([]byte(config.RemoteFolder)) + "}:", owner: true}, nil
	}
	db := sql.OpenDB(&dbwire.Connector{Dial: dial, TLS: handshake, Postgres: postgres, Database: n.Name, User: config.Secrets[0], Password: config.Secrets[1]})
	pool := &sqlPool{db: db, postgres: postgres, statements: make(map[string]*sql.Stmt)}
	db.SetMaxOpenConns(int(n.MaxOpenConns))
	db.SetMaxIdleConns(int(n.MaxIdleConns))
	db.SetConnMaxIdleTime(time.Minute)
	db.SetConnMaxLifetime(10 * time.Minute)
	return &sqlStorage{sqlPool: pool, folder: config.RemoteFolder, owner: true, options: n}, nil
}

func sqlOptions(m *DBConfig) *DBConfig {
	n := &DBConfig{MaxOpenConns: m.GetMaxOpenConns(), MaxIdleConns: m.GetMaxIdleConns()}
	n.AutoCreateTable = new(m.AutoCreateTable == nil || m.GetAutoCreateTable())
	n.DeleteBatchSize = m.GetDeleteBatchSize()
	if n.DeleteBatchSize == 0 {
		n.DeleteBatchSize = 8
	}
	if !m.GetDisablePrefetch() {
		n.PrefetchCount = m.GetPrefetchCount()
		if n.PrefetchCount == 0 {
			n.PrefetchCount = 8
		}
		n.PrefetchBytes = m.GetPrefetchBytes()
		if n.PrefetchBytes == 0 {
			n.PrefetchBytes = 4 << 20
		}
	}
	if n.MaxOpenConns == 0 {
		n.MaxOpenConns = 8
	}
	if n.MaxIdleConns == 0 {
		n.MaxIdleConns = min(4, n.MaxOpenConns)
	}

	n.Name = m.Name
	return n
}

func ValidateDBConfig(c *Config) error {
	_, _, err := parseDB(c)
	return err
}

func parseDB(c *Config) (*databaseEndpoint, *DBConfig, error) {
	if c == nil || c.Db == nil {
		return nil, nil, errors.New("missing db configuration")
	}
	if len(c.RemoteFolder) == 0 || len(c.RemoteFolder) > 128 || !utf8.ValidString(c.RemoteFolder) || strings.ContainsRune(c.RemoteFolder, 0) {
		return nil, nil, errors.New("db needs a 1-128 byte UTF-8 remoteFolder without NUL")
	}
	m := c.Db
	u, err := dbEndpoint(m.Endpoint)
	if err != nil {
		return nil, nil, err
	}

	if u.Scheme == "redis" {
		if (len(c.Secrets) != 1 && len(c.Secrets) != 2) || c.Secrets[0] == "" || c.Secrets[len(c.Secrets)-1] == "" {
			return nil, nil, errors.New("redis needs a password or username and password in secrets")
		}
		if m.Index > 1<<31-1 {
			return nil, nil, errors.New("redis index out of range")
		}
		if m.Name != "" || m.AutoCreateTable != nil || m.MaxOpenConns != 0 || m.MaxIdleConns != 0 || m.PrefetchCount != 0 || m.PrefetchBytes != 0 || m.DisablePrefetch || m.DeleteBatchSize != 0 {
			return nil, nil, errors.New("redis only accepts endpoint and index")
		}
		return u, &DBConfig{Endpoint: u.String(), Index: m.Index}, nil
	}
	if m.Index != 0 {
		return nil, nil, errors.New("index is only supported by redis")
	}
	if len(c.Secrets) != 2 || c.Secrets[0] == "" || c.Secrets[1] == "" || strings.ContainsRune(c.Secrets[0], 0) || strings.ContainsRune(c.Secrets[1], 0) {
		return nil, nil, errors.New("sql needs a username and password in secrets")
	}
	if strings.TrimSpace(m.Name) == "" || strings.ContainsRune(m.Name, 0) {
		return nil, nil, errors.New("sql needs a database")
	}
	n := sqlOptions(m)
	n.Endpoint = u.String()
	if n.DeleteBatchSize > 64 {
		return nil, nil, errors.New("sql deleteBatchSize must not exceed 64")
	}
	if n.PrefetchCount > 32 || n.PrefetchBytes > 8<<20 || n.PrefetchBytes < n.PrefetchCount {
		return nil, nil, errors.New("sql prefetch requires at most 32 segments and up to 8 MiB, with at least one byte per segment")
	}
	if n.MaxOpenConns > 128 || n.MaxIdleConns > n.MaxOpenConns {
		return nil, nil, errors.New("sql requires maxIdleConns <= maxOpenConns <= 128")
	}
	return u, n, nil
}
