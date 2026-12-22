# XDRIVE: SQL storage

Use `service: "sql"` with a writable PostgreSQL or MySQL primary.
Both peers need a build with this backend. Create the database and accounts
first. Xray can create the object table, not the database or accounts.

`sql.name` names the existing database on the server.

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
    "service": "sql",
    "remoteFolder": "link-a",
    "secrets": ["username", "password"],
    "sql": {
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
database connection is plaintext. Remove the old `sql.tls` setting; it is
rejected to avoid silent downgrades. TLS uses the stream trust settings and
does not fall back to plaintext. An explicit `tlsSettings.serverName`
overrides the endpoint hostname. A literal endpoint IP without a name
override is checked against the certificate IP SAN and sends no SNI.

MySQL upgrades within its protocol. PostgreSQL uses SSLRequest by default.
For PostgreSQL 17+ direct TLS set `tlsSettings.alpn` to `["postgresql"]`;
the server must negotiate that protocol. HTTP ALPN values are not sent.
The dial timeout is five seconds and each SQL operation has a ten-second deadline.

Restrict network access to peers. Use authenticated end-to-end encryption
above XDRIVE: database TLS does not protect stored objects from the operator. Logs and backups can retain deleted data.

## Permissions and initialization

Grant SELECT, INSERT and UPDATE on `xdrive_objects` to both peers.
Only the server needs DELETE. For automatic setup, grant CREATE on the
database (MySQL) or schema (PostgreSQL) to the initializing account.
Start that peer first. Give PostgreSQL users USAGE on the same trusted
schema and configure their search paths accordingly.
Revoke CREATE after setup. The default `sql.autoCreateTable: true` attempts
creation only if a server listing or client announcement
returns a missing-table error (PostgreSQL 42P01 or MySQL 1146), then
retries once. Other errors are propagated. Existing tables are not
altered or migrated. If peers use different accounts, grant table
permissions to the second account after initialization.
To avoid any DDL, set `sql.autoCreateTable` to `false` on both peers and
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
    "service": "sql",
    "remoteFolder": "link-a",
    "secrets": ["username", "password"],
    "segmentBytes": 131072,
    "flushIntervalMs": 2,
    "concurrency": 4,
    "pollIntervalMs": 8,
    "maxPollIntervalMs": 80,
    "eagerWindowMs": 80,
    "sql": {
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

Connection and tuning options belong to `sql`. Omitted options and zero
numeric values use these defaults:

| Field | Default | Meaning |
| --- | ---: | --- |
| sql.autoCreateTable | true | Create the fixed object table if missing |
| sql.maxOpenConns | 8 | Connections per pool, at most 128 |
| sql.maxIdleConns | min(4, maxOpenConns) | Idle connections, at most maxOpenConns |
| sql.prefetchCount | 8 | Number of candidate segments per listing, at most 32 |
| sql.prefetchBytes | 4194304 | Per-session payload budget, at most 8 MiB |
| sql.disablePrefetch | false | Fetch each payload with a separate Get |
| sql.deleteBatchSize | 8 | Maximum concurrent uplink discards per statement, 1 disables grouping, maximum 64 |

The adapter can return payloads alongside names in a single SELECT. Each
candidate gets an equal share of the byte budget. For example, 4 MiB / 8
covers eight 512 KiB segments. Larger objects are fetched normally. The
budget excludes object names, application buffers and driver overhead.
Multiply it by the number of simultaneous sessions when sizing memory.
Only the current listing is cached; consuming a key evicts it. A session
predicts the next candidates from Get requests. This hint never suppresses
names or acknowledges a segment. A miss or a retry uses a normal Get.
Use unique session IDs and do not modify another peer's live WAL objects.

Concurrent uplink deletes in a session can share one statement for the same
directory and cancellation signal. The first caller yields once, without a
batch timer. Each caller waits for its SQL result. Separate groups can run
in parallel. This reduces statements, not the number of rows logged. It
does not change the WAL's best-effort discard queue or session cleanup.

### Choosing a profile

Historical measurements below predate the switch to prepared statements.

Local MySQL 8.0.46 (ROW binlog), eight concurrent reads, 20 ms simulated
additional database RTT. Median time in milliseconds for one WAL poll with
no history, seven samples after two warmups, known next segment, 4 MiB budget:

| Payload | Off | 4 candidates | 8 candidates | 16 candidates |
| --- | ---: | ---: | ---: | ---: |
| 8 x 128 KiB | 48.01 | 49.34 | 25.00 | 24.00 |
| 8 x 512 KiB | 48.05 | 51.10 | 25.55 | 50.69 |

For 8 x 512 KiB with eight candidates, budgets of 1, 4 and 8 MiB took
49.92, 25.86 and 26.50 ms respectively. A 1 KiB single-segment poll
dropped from 45.73 to 23.08 ms. Prefetch trades SQL evaluation and
memory for fewer round trips; it can be slower for long directories on
low-latency links. Disable it when the trade-off is unfavorable.

For 128 uplink deletes (4 KiB each, eight workers), median over five
runs after warmup, measured with the isolated server's Com_delete counter:

| Batch limit | Loopback statements / ms | Added 20 ms RTT statements / ms |
| --- | ---: | ---: |
| 1 | 128 / 5.34 | 128 / 360.85 |
| 4 | 51 / 4.40 | 58 / 367.74 |
| 8 | 47 / 4.40 | 48 / 370.37 |

These are component measurements, not end-to-end proxy timings. The
defaults favor fewer database requests, not minimum remote cleanup time.
Batch sizes depend on scheduling. The benchmark waits for all deletes
and does not count drops from the WAL's bounded queue.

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
`go test ./transport/internet/xdrive -run TestSQL` from the repository root.
Repeat with each database endpoint. To test a front, set
`XRAY_XDRIVE_SQL_ADDRESS` to `host:port`. Optional
`XRAY_XDRIVE_SQL_SERVER_NAME` overrides the TLS name. Use
`XRAY_XDRIVE_SQL_DIRECT_TLS=1` to test PostgreSQL 17+ direct TLS.
Each integration test uses a random
folder and removes it on completion.
