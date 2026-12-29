package xdrive

import (
	"context"
	"errors"
	"strings"

	"github.com/xtls/xray-core/common/dbwire"
)

// Keep both directions and the collector index in the same Redis slot.
// Index first so a failed write cannot leave an undiscoverable stream.
const redisPut = `redis.call('SADD', KEYS[1], ARGV[1])
redis.call('ZADD', KEYS[3], 0, ARGV[2])
return redis.call('HSET', KEYS[2], ARGV[2], ARGV[3])`

const redisDelete = `redis.call('HDEL', KEYS[1], ARGV[1])
return redis.call('ZREM', KEYS[2], ARGV[1])`

const redisDrop = `redis.call('DEL', KEYS[2], KEYS[3], KEYS[4], KEYS[5])
return redis.call('SREM', KEYS[1], ARGV[1])`

type redisStorage struct {
	client *dbwire.RedisClient
	prefix string
	owner  bool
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
	return s.client.Put(ctx, data, "EVAL", redisPut, "3", s.prefix+streamsDir, s.prefix+dir, s.prefix+dir+":wal", id, name)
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
		up, down := s.prefix+uplinkPrefix(id), s.prefix+downlinkPrefix(id)
		return s.client.Exec(ctx, "EVAL", redisDrop, "5", s.prefix+streamsDir, up, down, up+":wal", down+":wal", id)
	}
	dir, name, _, err := redisObject(path)
	if err != nil {
		return err
	}
	if dir != sessionsDir {
		return s.client.Exec(ctx, "EVAL", redisDelete, "2", s.prefix+dir, s.prefix+dir+":wal", name)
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
	return redisEntries(s.client.Names(ctx, cmd, s.prefix+prefix))
}

func (s *redisStorage) listWAL(ctx context.Context, prefix string, next int64) ([]Entry, error) {
	if _, ok := redisStream(prefix); !ok {
		return nil, errors.New("invalid redis stream directory")
	}
	min := "-"
	if lower := walLowerBound(next); lower != "" {
		min = "[" + lower
	}
	return redisEntries(s.client.Names(ctx, "ZRANGEBYLEX", s.prefix+prefix+":wal", min, "+"))
}

func redisEntries(names []string, err error) ([]Entry, error) {
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, len(names))
	for i, name := range names {
		entries[i].Name = name
	}
	return entries, nil
}
