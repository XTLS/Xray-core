package xdrive

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/rediswire"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Keep both directions and the collector index in the same Redis slot.
// Index first so a failed write cannot leave an undiscoverable stream.
const redisPut = `redis.call('SADD', KEYS[1], ARGV[1])
return redis.call('HSET', KEYS[2], ARGV[2], ARGV[3])`

const redisDrop = `redis.call('DEL', KEYS[2], KEYS[3])
return redis.call('SREM', KEYS[1], ARGV[1])`

func redisAddress(c *Config) (string, error) {
	if c == nil || c.Redis == nil {
		return "", errors.New("missing redis configuration")
	}
	if len(c.RemoteFolder) == 0 || len(c.RemoteFolder) > 128 {
		return "", errors.New("redis needs a 1-128 byte remoteFolder")
	}
	if (len(c.Secrets) != 1 && len(c.Secrets) != 2) || c.Secrets[0] == "" || c.Secrets[len(c.Secrets)-1] == "" {
		return "", errors.New("redis needs a password or username and password in secrets")
	}
	if c.Redis.GetDb() > 1<<31-1 {
		return "", errors.New("redis db out of range")
	}
	host, port := c.Redis.GetEndpoint(), "6379"
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && net.ParseIP(host[1:len(host)-1]) != nil {
		host = host[1 : len(host)-1]
	} else if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		var err error
		host, port, err = net.SplitHostPort(host)
		if err != nil {
			return "", errors.New("redis endpoint must be host or host:port")
		}
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || host == "" || strings.ContainsAny(host, " \r\n\t/@?#[]\\\x00") {
		return "", errors.New("invalid redis host or port")
	}
	return net.JoinHostPort(host, strconv.FormatUint(p, 10)), nil
}

func ValidateRedisConfig(c *Config) error {
	_, err := redisAddress(c)
	return err
}

type redisStorage struct {
	client *rediswire.Client
	prefix string
	owner  bool
}

func newRedisStorage(stream *internet.MemoryStreamConfig, c *Config) (backend, error) {
	addr, err := redisAddress(c)
	if err != nil {
		return nil, err
	}
	if stream == nil {
		stream = &internet.MemoryStreamConfig{}
	} else if front := stream.Destination; front != nil && front.Address == xnet.AnyIP && front.Port == 0 {
		// VLESS uses 0.0.0.0:0 for an omitted front.
		stream = new(*stream)
		stream.Destination = nil
	}
	cfg := tls.ConfigFromStreamSettings(stream)
	if cfg == nil && (stream.SecurityType != "" || stream.SecuritySettings != nil) {
		return nil, errors.New("Redis transport requires TLS or no security settings")
	}
	connect := serviceDial(context.Background(), stream, func(ctx context.Context, raw net.Conn, host xnet.Destination) (net.Conn, error) {
		if cfg == nil {
			return raw, nil
		}
		secure := cfg.GetTLSConfig(tls.WithDestination(host))
		secure.NextProtos = nil
		client := tls.Client(raw, secure).(tls.Interface)
		if err := client.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return client, nil
	})
	client := rediswire.New(func(ctx context.Context) (net.Conn, error) { return connect(ctx, "tcp", addr) }, c.Secrets, c.Redis.Db)
	return &redisStorage{client: client, prefix: "xdrive:{" + hex.EncodeToString([]byte(c.RemoteFolder)) + "}:", owner: true}, nil
}

func (s *redisStorage) session() backend {
	return &redisStorage{client: s.client, prefix: s.prefix}
}

func (s *redisStorage) Close() error {
	if s.owner {
		return s.client.Close()
	}
	return nil
}

func redisStream(dir string) (string, bool) {
	rest, ok := strings.CutPrefix(dir, streamsDir+"/")
	id, direction, _ := strings.Cut(rest, "/")
	return id, ok && safeSessionID(id) && (direction == uplinkDir || direction == downlinkDir)
}

func redisObject(path string) (dir, name, id string, err error) {
	i := strings.LastIndexByte(path, '/')
	if i > 0 && i < len(path)-1 {
		dir, name = path[:i], path[i+1:]
		if dir == sessionsDir {
			return dir, name, "", nil
		}
		if id, ok := redisStream(dir); ok {
			return dir, name, id, nil
		}
	}
	return "", "", "", errors.New("invalid redis object path")
}

func (s *redisStorage) Put(ctx context.Context, path string, data []byte) error {
	dir, name, id, err := redisObject(path)
	if err != nil {
		return err
	}
	if len(data) > maxSegmentBytes {
		return errors.New("redis object exceeds segment limit")
	}
	if id == "" {
		return s.client.Put(ctx, data, "HSET", s.prefix+dir, name)
	}
	return s.client.Put(ctx, data, "EVAL", redisPut, "2", s.prefix+streamsDir, s.prefix+dir, id, name)
}

func (s *redisStorage) Get(ctx context.Context, path string) ([]byte, error) {
	dir, name, _, err := redisObject(path)
	if err != nil {
		return nil, err
	}
	data, err := s.client.Get(ctx, s.prefix+dir, name, maxSegmentBytes)
	if err == nil && data == nil {
		return nil, errNotFound
	}
	return data, err
}

func (s *redisStorage) Delete(ctx context.Context, path string) error {
	if id, ok := strings.CutPrefix(path, streamsDir+"/"); ok && safeSessionID(id) {
		return s.client.Exec(ctx, "EVAL", redisDrop, "3", s.prefix+streamsDir, s.prefix+uplinkPrefix(id), s.prefix+downlinkPrefix(id), id)
	}
	dir, name, _, err := redisObject(path)
	if err != nil {
		return err
	}
	return s.client.Exec(ctx, "HDEL", s.prefix+dir, name)
}

func (s *redisStorage) List(ctx context.Context, prefix string) ([]Entry, error) {
	cmd := "HKEYS"
	if prefix == streamsDir {
		cmd = "SMEMBERS"
	} else if _, ok := redisStream(prefix); !ok && prefix != sessionsDir {
		return nil, errors.New("invalid redis directory")
	}
	names, err := s.client.Names(ctx, cmd, s.prefix+prefix)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, len(names))
	for i, name := range names {
		entries[i].Name = name
	}
	return entries, nil
}
