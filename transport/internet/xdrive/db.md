# XDRIVE database storage

Point both peers at the same writable database and use one listener per
`remoteFolder` (1–128 UTF-8 bytes). The endpoint scheme selects the backend.

```json
{
  "network": "xdrive",
  "security": "tls",
  "xdriveSettings": {
    "service": "db",
    "remoteFolder": "link-a",
    "secrets": ["username", "password"],
    "db": { "endpoint": "mysql://db.example.org", "name": "xdrive" }
  }
}
```

In this example, `db.name` selects the MySQL database `xdrive`, while
`remoteFolder` identifies the link `link-a` within it. Both peers must use
the same folder. Other links can share the database by using different
folders. MySQL and PostgreSQL store the folder in `xdrive_objects.folder`;
Redis encodes it in the key prefix.

| Endpoint | Default port | Database |
| --- | ---: | --- |
| `mysql://host[:port]` | 3306 | `db.name` (required) |
| `postgres://host[:port]` | 5432 | `db.name` (required) |
| `redis://host[:port]` | 6379 | `db.index` (default 0); omit `name` |

Bracket IPv6 addresses. Keep credentials, paths and query parameters out of
the endpoint. An outbound address overrides only the dial target. TLS uses
`tlsSettings.serverName` or the endpoint host. Without stream TLS the connection
is plaintext. Use end-to-end encryption to protect data stored on the server.

## MySQL and PostgreSQL

Create the database and accounts first. Grant both peers SELECT, INSERT and
UPDATE on `xdrive_objects`, and the listener DELETE. With `autoCreateTable`
enabled (default), grant the initializing peer CREATE until the table exists.
PostgreSQL peers need USAGE and the same schema search path. For manual setup,
use the schema in `db.go` and set `autoCreateTable` to false on both peers.
Preserve byte ordering for WAL range queries.

- MySQL: use `caching_sha2_password` over TLS. Allow `max_allowed_packet`
  room for a segment plus framing.
- PostgreSQL: use SCRAM-SHA-256. TLS requires PostgreSQL 17+ with direct TLS
  and `postgresql` ALPN.

Pool and batching defaults under `db`: `maxOpenConns` 8, `maxIdleConns` 4
(capped at the open limit), `deleteBatchSize` 8. Each session prefetches
up to 8 segments (`prefetchCount`) within 4 MiB (`prefetchBytes`).
Set `disablePrefetch` to true to fetch each payload separately.

## Redis

Use a primary without eviction. Native cluster redirects are unsupported.
Password-only AUTH accepts `["password"]`. TLS runs before AUTH.
Use a fresh folder when upgrading from the unindexed Redis draft.

Restrict keys to `xdrive:{<hex of remoteFolder bytes>}:` and its descendants.
Allow AUTH, PING, HSET, HGET, HKEYS, EVAL, SADD, ZADD and ZRANGEBYLEX;
nonzero databases also require SELECT. The listener additionally needs
SMEMBERS, HDEL, ZREM, DEL and SREM. Lua scripts maintain the payload hashes
and sorted WAL indexes together. Cleanup is best effort, not a TTL.

## Integration tests

Use disposable databases with trusted TLS certificates. Set
`XRAY_XDRIVE_DB_{ENDPOINT,DATABASE,USER,PASSWORD}` for MySQL or PostgreSQL,
or `XRAY_XDRIVE_REDIS_{ENDPOINT,PASSWORD}` and optionally
`XRAY_XDRIVE_REDIS_USER` for Redis with database 1 enabled.
Run `go test -race -count=1 ./transport/internet/xdrive` from the repository root.
