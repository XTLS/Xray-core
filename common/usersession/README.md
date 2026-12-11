# Experimental user session revocation

This prototype adds an optional dispatcher-owned registry and a
`UserSessionService` alongside `HandlerService`. It targets authenticated VLESS
(including Vision and XHTTP) and Hysteria2 streams.

It does not match sockets by IP, delete authentication entries, change account
status, or restart an inbound. A block:

1. Sets an absolute admission deadline, serialized with stream registration.
2. Cancels and closes the registered protocol-owned streams for that email.
3. Rejects newly authenticated streams until the deadline, including streams
   arriving over an already-authenticated Hysteria2 transport.

Closing the protocol-owned connection is necessary for the Vision splice path;
cancelling a downstream context alone is insufficient. VLESS registers the
authenticated carrier before entering Mux/Reverse handling. A stream's ordinary
completion unregisters it. Callbacks run outside the registry lock.

## API

The API uses the existing core API transport/access boundary:

- `BlockUserSessions {email, until_unix_ms}` → `{revoked_sessions}`.
- `UnblockUserSessions {email}` → `{}`.

The deadline must be in the future, at most 24 hours away. Emails are
case-insensitive within the registry. Retrying the same absolute deadline does
not extend it. Expiry/unblock affects admission only, never recreates users or
resurrects old streams. Close errors are reported and leave admission blocked.
The CLI adds `api blockuser -email ... -seconds 300` and `api unblockuser -email ...`.

## Scope and control-plane responsibilities

- State is volatile and local to one core instance. The control plane must own
  durable leases and supply `userSessionBlocks: [{email, untilUnixMs}]` in the
  initial JSON configuration on every restart. These blocks are installed at
  dispatcher initialization, **before admitting traffic**. Expired entries are
  skipped; invalid active leases fail initialization.
  This prototype alone is not a restart-safe abuse blocker.
- Only VLESS and Hysteria2 are instrumented. The API rejects a block when the
  current user is found on an unsupported inbound. Adding an unsupported inbound
  later is not protected by this prototype.
- Email is an administrator-assigned identity, not a device identifier. Accounts
  sharing an email are intentionally treated as one identity.
- Existing RemoveUser behavior is unchanged.
- Initial registry tests cover concurrent admission/revocation, neighbouring
  identities, instance isolation, deadline replacement/expiry, callback reentry,
  close failures, and interrupted blocking reads. Real transport testing belongs
  to the isolated integration harness; unit tests do not establish transport
  coverage or production readiness.

This is a draft API/implementation for review, not a production release.
