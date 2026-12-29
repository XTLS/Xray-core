# XDRIVE: SQL storage

Use `service: "db"` with a writable PostgreSQL or MySQL primary.
For Redis, see [Redis storage](redis.md). Replace both the old service value
and the settings key `sql` with `db`; the SQL schema is unchanged.
Both peers need a build with this backend. Create the database and accounts
first. Xray can create the object table, not the database or accounts.

`db.name` names the existing database on the server.

The SQL backend uses prepared statements for object operations. Values
are bound separately, including binary payloads. Only the number of
placeholders varies for bounded prefetch and delete batches. Batched
deletes repeat an existing key to round up to a power of two, so at most
seven batch shapes are prepared per connection. Each pool
prepares on first use and closes its statements with the last owner.

## Setup

Use the following stream settings on both peers. Replace the example
credentials and endpoint on each side. The database and `remoteFolder`
must identify the same storage on the same writable primary.

```json
{
  "network": "xdrive",
  "security": "tls",
  "xdriveSettings": {
    "service": "db",
    "remoteFolder": "link-a",
    "secrets": ["username", "password"],
    "db": {
      "endpoint": "postgres://db.example.org",
      "name": "xdrive"
    }
  }
}
```

`secrets` takes exactly two nonempty strings: username, then password.
Use normal JSON escaping, not URL encoding. Protect the configuration
as a credential and do not publish it. Use distinct accounts when possible.
The folder is a namespace (1–128 bytes), not an access control boundary.
Use one listener per folder and separate databases for different trust domains.

Use `postgres://db.example.org` (default TCP 5432) or
`mysql://db.example.org` (default TCP 3306). A non-default port can be
specified, e.g. `mysql://[2001:db8::1]:3307`. Do not include credentials,
a database path, query parameters or a fragment in the endpoint.

### Dial address and TLS

XDRIVE dials `streamSettings.address` when set. Otherwise an outbound
uses its destination address if present. With neither, it dials the SQL
endpoint. A nonzero port on the selected front overrides the endpoint port.
Neither override changes the TLS name. For example, dialing `192.0.2.1` with
`postgres://db.example.org` still verifies `db.example.org`.

Set `streamSettings.security` to `"tls"` on each peer. Without it the
database connection is plaintext. TLS uses the stream trust settings and
does not fall back to plaintext. An explicit `tlsSettings.serverName`
overrides the endpoint hostname. A literal endpoint IP without a name
override is checked against the certificate IP SAN and sends no SNI.

MySQL reads the greeting and sends SSLRequest before handing the connection
to Xray's TLS client. SQL uses standard TLS, not browser fingerprint
emulation. Only the protocol negotiation precedes TLS; the login
response is sent inside the encrypted channel when TLS is configured.

For MySQL, use a maintained release with modern TLS support. MySQL 8.0.28
was the oldest version tested successfully over TLS, not a hard version
check. The stock MySQL 5.7.44 image failed TLS negotiation with Go 1.27.5.
Upgrade the server rather than weakening TLS or switching to plaintext.

Encrypted PostgreSQL connections require
PostgreSQL 17+ with direct TLS. XDRIVE sets ALPN to `postgresql` automatically
and rejects the connection if the server does not negotiate it.
Dial and login share a five-second timeout. SQL operations have a ten-second deadline.

On checkout after at least one second idle, the pool checks the connection
with MySQL COM_PING or PostgreSQL Sync (two-second limit). This is not a
background keepalive. A failed check discards the connection before executing
the statement. Only statement preparation and reads that have not yet
returned results can be retried on transport failure. A disconnect during a write can still fail the operation;
XDRIVE does not automatically replay an ambiguous write.

[common/dbwire](../../../common/dbwire) implements only the prepared
statements and binary results needed here. Use Query for read-only statements
returning one or two columns, and Exec for writes without results. XDRIVE
owns the schema, queries and Go `database/sql` pool. No global driver is registered.

- MySQL Classic: use `caching_sha2_password` over TLS. Full authentication
  requires TLS; there is no RSA key exchange on a plaintext connection.
  `mysql_native_password` is also supported where available.
- PostgreSQL: use SCRAM-SHA-256 (up to 1,000,000 iterations). Supply an
  already normalized password if it requires SASLprep. Password messages
  are accepted only over TLS. MD5 and SCRAM-PLUS are not supported.

Restrict network access to peers. Use authenticated end-to-end encryption
above XDRIVE: database TLS does not protect stored objects from the operator. Logs and backups can retain deleted data.

## Permissions and initialization

Grant SELECT, INSERT and UPDATE on `xdrive_objects` to both peers.
Only the server needs DELETE. For automatic setup, grant CREATE on the
database (MySQL) or schema (PostgreSQL) to the initializing account.
Start that peer first. Give PostgreSQL users USAGE on the same trusted
schema and configure their search paths accordingly.
Revoke CREATE after setup. The default `db.autoCreateTable: true` attempts
creation only if a server listing or client announcement
returns a missing-table error (PostgreSQL 42P01 or MySQL 1146), then
retries once. Other errors are propagated. Existing tables are not
altered or migrated. If peers use different accounts, grant table
permissions to the second account after initialization.
To avoid any DDL, set `db.autoCreateTable` to `false` on both peers and
provision the table manually. Use byte ordering for object keys: directory
ranges depend on it.

PostgreSQL:

```sql
CREATE TABLE xdrive_objects (
    folder VARCHAR(128) COLLATE "C" NOT NULL,
    dir VARCHAR(128) COLLATE "C" NOT NULL,
    name VARCHAR(128) COLLATE "C" NOT NULL,
    payload BYTEA NOT NULL,
    PRIMARY KEY (folder, dir, name)
);
```

MySQL:

```sql
CREATE TABLE xdrive_objects (
    folder VARBINARY(128) NOT NULL,
    dir VARBINARY(128) NOT NULL,
    name VARBINARY(128) NOT NULL,
    payload LONGBLOB NOT NULL,
    PRIMARY KEY (folder, dir, name)
);
```

## Tuning example

```json
{
  "network": "xdrive",
  "security": "tls",
  "xdriveSettings": {
    "service": "db",
    "remoteFolder": "link-a",
    "secrets": ["username", "password"],
    "segmentBytes": 131072,
    "flushIntervalMs": 2,
    "concurrency": 4,
    "pollIntervalMs": 8,
    "maxPollIntervalMs": 80,
    "eagerWindowMs": 80,
    "db": {
      "endpoint": "postgres://db.example.org",
      "name": "xdrive",
      "autoCreateTable": true,
      "maxOpenConns": 6,
      "maxIdleConns": 4,
      "prefetchCount": 8,
      "prefetchBytes": 4194304,
      "disablePrefetch": false,
      "deleteBatchSize": 8
    }
  }
}
```

Connection and tuning options belong to `db`. Omitted options and zero
numeric values use these defaults:

| Field | Default | Meaning |
| --- | ---: | --- |
| db.autoCreateTable | true | Create the fixed object table if missing |
| db.maxOpenConns | 8 | Connections per pool, at most 128 |
| db.maxIdleConns | min(4, maxOpenConns) | Idle connections, at most maxOpenConns |
| db.prefetchCount | 8 | Number of candidate segments per listing, at most 32 |
| db.prefetchBytes | 4194304 | Per-session payload budget, at most 8 MiB |
| db.disablePrefetch | false | Fetch each payload with a separate Get |
| db.deleteBatchSize | 8 | Maximum concurrent uplink discards per statement, 1 disables grouping, maximum 64 |

The adapter can return payloads alongside names in a single SELECT. Each
candidate gets an equal share of the byte budget. For example, 4 MiB / 8
covers eight 512 KiB segments. Larger objects are fetched normally. The
budget excludes object names, application buffers and driver overhead.
Multiply it by the number of simultaneous sessions when sizing memory.
Only the current listing is cached; consuming a key evicts it. WAL readers request
names starting at the next undelivered sequence and prefetch from there.
Later segments remain visible across gaps. If numeric width can break
lexical ordering, the reader uses a full listing. Only in-order delivery
advances the cursor. Ordinary List requests still return all names.
A miss or a retry uses a normal Get.
Use unique session IDs and do not modify another peer's live WAL objects.

Concurrent uplink deletes in a session can share one statement for the same
directory and cancellation signal. The first caller yields once, without a
batch timer. Each caller waits for its SQL result. Separate groups can run
in parallel. This reduces statements, not the number of rows logged. It
does not change the WAL's best-effort discard queue or session cleanup.

### Choosing a profile

Prefetch trades memory and SQL evaluation for fewer round trips. It can
be slower for long directories on low-latency links. Batching deletes
reduces statement counts but does not guarantee faster cleanup.

Keep segments well below both driver and server packet limits, allowing for
binary protocol overhead. Larger segments reduce write counts for bulk transfers;
short flush intervals can fragment interactive traffic into many writes.
Each segment is an upsert. Watch write latency, redo/binlog volume, storage and CPU.

Overlapping dials using the same transport profile share a pool until the last
owner closes. Accepted sessions borrow the listener pool. Budget for both
ends, every config and every process. A shorter poll interval trades database
queries for latency. A shorter eager window backs off sooner, but the first
request after idle may wait for the maximum interval. Measure cold and warm
requests separately. Clients do not delete downloaded segments. Budget
for the entire download history until server-side session cleanup. Cleanup
is best effort. Monitor abandoned rows after crashes; stop both peers
before dropping an isolated test schema.

## Selecting a direction

SQL is a bidirectional storage backend, not an XHTTP mode. For a split
XHTTP connection use separate upload and download connections to the same
XHTTP handler. Forward the selected connection through a loopback-only
TCP inbound, an encrypted XDRIVE outbound and a receiver restricted to that
handler. Preserve the original Host, TLS server name and path.

- Cloud client: point the main destination at the local forwarder and
  `downloadSettings` at the public XHTTP endpoint.
- Cloud server: keep the main destination public and point
  `downloadSettings` at the local forwarder.

Use packet-up or stream-up, not stream-one. Responses, handshakes and
control traffic still cross both paths. This does not change traffic between
the Xray server and the final destination or guarantee lower transfer costs.

## Integration test

Set `XRAY_XDRIVE_SQL_ENDPOINT`, `XRAY_XDRIVE_SQL_DATABASE`,
`XRAY_XDRIVE_SQL_USER` and `XRAY_XDRIVE_SQL_PASSWORD` for an isolated
test database with TLS trusted by the system. The account needs server permissions and
CREATE if the table is absent. Run
`go test ./transport/internet/xdrive -run 'TestSQL|TestDBConfig|TestWALCursor'` from the repository root.
Repeat with each database endpoint. For MySQL, allow room in
`max_allowed_packet` for the 16 MiB segment plus protocol overhead
in `TestSQLMaxSegment` (64 MiB was used in testing). To test a front, set
`XRAY_XDRIVE_SQL_ADDRESS` to `host:port`. Optional
`XRAY_XDRIVE_SQL_SERVER_NAME` overrides the TLS name.
For an isolated test server, `XRAY_XDRIVE_SQL_CERT_SHA256` pins the leaf
certificate (64 hexadecimal digits). To exercise plaintext on an isolated
loopback test database, set `XRAY_XDRIVE_SQL_PLAINTEXT=1` instead.
Each integration test uses a random folder and removes it on completion.
