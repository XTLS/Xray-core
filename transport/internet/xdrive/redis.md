# XDRIVE: Redis storage

Use one writable Redis primary and one listener per folder. Both peers need
Redis support, the same logical database and the same folder. For example:

```json
{
  "network": "xdrive",
  "security": "tls",
  "tlsSettings": { "serverName": "redis.example.org" },
  "xdriveSettings": {
    "service": "redis",
    "remoteFolder": "link-a",
    "secrets": ["username", "password"],
    "redis": { "endpoint": "redis.example.org:6379", "db": 0 }
  }
}
```

Use a host or IP with an optional port (default 6379; bracket IPv6 with a
port). The database defaults to 0. Use `["password"]` for password-only AUTH.
Do not put credentials or a URL scheme in the endpoint.

Like SQL, Redis uses the stream's dial address and TLS settings. Omit the
outbound address and port to dial the endpoint. A front changes the dial
target, not the TLS name: explicit serverName takes precedence over the
endpoint hostname. TLS runs before AUTH and never falls back to plaintext.
Omitting stream security sends credentials and data in plaintext. Protect
payloads end to end above XDRIVE; TLS to Redis does not hide stored data
from the operator.

## Storage and permissions

Keys start with `xdrive:{<hex of remoteFolder bytes>}:`. Use a nonempty
folder of at most 128 bytes. Restrict ACLs to the key prefix. Each direction
and the session announcements use hashes. A set indexes streams for the
existing collector. Two fixed Lua scripts keep that index and the direction
hashes consistent with concurrent cleanup. No database-wide scans or flushes
are needed.

Allow AUTH, PING, HSET, HGET, HKEYS, EVAL and SADD. Nonzero databases
also need SELECT. The listener additionally needs SMEMBERS, HDEL, DEL
and SREM. Use a dedicated database with no eviction. Budget for retained
downlink data until session cleanup. Cleanup is best effort, not a key TTL.

The minimal RESP2 client uses up to eight connections per shared profile.
It checks idle connections on checkout, not in the background, and never
replays a command after an uncertain write. Listings are bounded to 1,048,576
names and 32 MiB of name data per reply. Use a primary or compatible proxy;
native cluster redirects, replicas and deployments that block EVAL are not
supported.

## Testing

Set `XRAY_XDRIVE_REDIS_ENDPOINT`, `XRAY_XDRIVE_REDIS_PASSWORD` and optionally
`XRAY_XDRIVE_REDIS_USER` for a disposable instance with database 1 enabled.
The test uses a random folder and a system-trusted TLS certificate by default.
Set `XRAY_XDRIVE_REDIS_PLAINTEXT=1` only for an isolated plaintext test.

```sh
go test -race ./common/rediswire ./transport/internet/xdrive -count=1
go test ./infra/conf -run XDrive
```
