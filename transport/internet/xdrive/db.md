# XDRIVE database storage

Use the same endpoint on both peers. Give each independent listener its own
table or Redis key prefix. The legacy JSON key
`remoteFolder` is an alias for `endpoint`; use one or the other.

```json
{
  "network": "xdrive",
  "security": "tls",
  "xdriveSettings": {
    "service": "db",
    "endpoint": "mysql://db.example.org/mydb/objects",
    "secrets": ["username", "password"]
  }
}
```

| Endpoint | Default port |
| --- | ---: |
| `mysql://host[:port]/database/table` | 3306 |
| `postgres://host[:port]/database/table` | 5432 |
| `redis://host[:port]/0` | 6379 |

These are XDRIVE endpoints, not driver DSNs. Bracket IPv6 addresses. Use
literal path components without spaces, escapes, credentials or query
parameters. The Redis database number is required; use `0` for the default.
An outbound address overrides only the dial target. TLS uses
`tlsSettings.serverName` or the endpoint host. Without stream TLS the connection
is plaintext. Use end-to-end encryption to protect data stored on the server.

## MySQL and PostgreSQL

Use a new table when upgrading from the old shared table with a folder column.
Xray does not migrate it. Table names are quoted and must match
`[A-Za-z_][A-Za-z0-9_]{0,62}`. The primary key is now (parent, name).

Create the database and accounts first. Grant both peers SELECT, INSERT and
UPDATE on the specified table, and the listener DELETE. With `autoCreateTable`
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

Use `redis://host/0` for database 0. The optional `db.prefix` in
`xdriveSettings` defaults to `xdrive`. Move any previous top-level `prefix`
or endpoint suffix (e.g. `redis://host/0/link-a`) to `db.prefix` on both peers:

```json
{
  "service": "db",
  "endpoint": "redis://host/0",
  "db": {"prefix": "link-a"},
  "secrets": ["password"]
}
```

Use a primary without eviction. Native cluster redirects are unsupported.
Password-only AUTH accepts `["password"]`. TLS runs before AUTH.

Restrict keys to `{prefix}:` and its descendants.
Allow AUTH, PING, HSET, HGET, HKEYS, EVAL, SADD, ZADD and ZRANGEBYLEX;
nonzero databases also require SELECT. The listener additionally needs
SMEMBERS, HDEL, ZREM, DEL and SREM. Lua scripts maintain the payload hashes
and sorted WAL indexes together. Cleanup is best effort, not a TTL.

## Integration tests

Use disposable databases with trusted TLS certificates. Set
`XRAY_XDRIVE_DB_{ENDPOINT,USER,PASSWORD}` for MySQL or PostgreSQL,
or `XRAY_XDRIVE_REDIS_{ENDPOINT,PASSWORD}` and optionally
`XRAY_XDRIVE_REDIS_USER` for Redis.
Run `go test -race -count=1 ./transport/internet/xdrive` from the repository root.
For SQL, omit the test table (e.g. `mysql://host/mydb`). For Redis, include
the database number (e.g. `redis://host/1`). Tests generate a random table
or prefix and drop the test table on cleanup.
