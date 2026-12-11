package routing

import "github.com/xtls/xray-core/common/usersession"

// UserSessionController is an optional dispatcher capability for authenticated
// inbound protocols. The registry is shared across inbounds of one core only.
type UserSessionController interface {
	UserSessions() *usersession.UserSessions
}
