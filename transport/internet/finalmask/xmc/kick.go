package xmc

import "fmt"

// Every reason vanilla sends while a connection is still logging in is a
// translatable component; a literal {"text": ...} component is what the mask
// used to send for the whitelist rejection and it is a fingerprint. The text
// itself is identical, but a client (or a proxy that reads raw packets) sees
// the component type, and the text follows the client's language instead of
// always being English.
//
// These constants are the complete set of reasons this mask can send before the
// configuration state. The version a reason names is the row the server
// presents, so the caller passes that row instead of the newest release: the
// same message has to be built from the translation key for every supported
// protocol number, not only for 26.3.
const (
	disconnectTransfersDisabled  = `{"translate":"multiplayer.disconnect.transfers_disabled"}`
	disconnectUnverifiedUsername = `{"translate":"multiplayer.disconnect.unverified_username"}`
	disconnectAuthServersDown    = `{"translate":"multiplayer.disconnect.authservers_down"}`
	disconnectNotWhitelisted     = `{"translate":"multiplayer.disconnect.not_whitelisted"}`
	disconnectSlowLogin          = `{"translate":"multiplayer.disconnect.slow_login"}`
)

// disconnect.genericReason is the one reason vanilla builds from the Java
// exception that killed the connection: the argument is "Internal Exception: "
// plus the exception's toString. Go cannot produce a Java exception, so the
// only way to send the same bytes is to hardcode the strings vanilla sends.
// Each of the four was observed on vanilla 26.3 and is stable across runs; a
// fabricated exception class or message would be a different fingerprint, which
// is why the mask sends these verbatim and nothing else.
const (
	exceptionInvalidUsername = "Internal Exception: java.lang.IllegalStateException: Invalid characters in username"
	exceptionNameTooLong     = "Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:hello'"
	exceptionUnexpectedHello = "Internal Exception: java.lang.IllegalStateException: Unexpected hello packet"
	exceptionUnexpectedKey   = "Internal Exception: java.lang.IllegalStateException: Unexpected key packet"
	exceptionProtocolError   = "Internal Exception: java.lang.IllegalStateException: Protocol error"
)

// genericReason is the Login Disconnect vanilla sends from
// Connection.exceptionCaught for a login-state protocol fault.
func genericReason(exception string) string {
	return fmt.Sprintf(`{"translate":"disconnect.genericReason","with":[%q]}`, exception)
}

// loginRejectReason is the Login Disconnect a vanilla server of the given row
// sends for a client that named another protocol version. Vanilla splits the
// message at 1.20.5 (754): older clients are told to update, newer ones that
// the server is incompatible. The version argument is the release the server
// presents, which is this row's name: a server pinned to 1.21.1 answers with
// "1.21.1", exactly like the vanilla server it is imitating.
func loginRejectReason(server protocolVersion, client Varint) string {
	key := "multiplayer.disconnect.incompatible"
	if client < 754 {
		key = "multiplayer.disconnect.outdated_client"
	}
	return fmt.Sprintf(`{"translate":%q,"with":[%q]}`, key, server.name)
}
