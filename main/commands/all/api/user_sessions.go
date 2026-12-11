package api

import (
	"time"

	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/main/commands/base"
)

var cmdBlockUserSessions = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} api blockuser [-s address] -email user -seconds 300",
	Short:       "Temporarily block VLESS/Hysteria2 user sessions",
	Long:        "Blocks user-owned streams across VLESS/Hysteria2 inbounds of this core. State is volatile.",
	Run: func(cmd *base.Command, args []string) {
		setSharedFlags(cmd)
		email := cmd.Flag.String("email", "", "Authenticated user email")
		seconds := cmd.Flag.Int64("seconds", 300, "Duration (1..86400 seconds)")
		cmd.Flag.Parse(args)
		if *email == "" || *seconds < 1 || *seconds > 86400 {
			base.Fatalf("email and seconds in 1..86400 required")
		}
		conn, ctx, close := dialAPIServer()
		defer close()
		resp, err := command.NewUserSessionServiceClient(conn).BlockUserSessions(ctx, &command.BlockUserSessionsRequest{
			Email: *email, UntilUnixMs: time.Now().Add(time.Duration(*seconds) * time.Second).UnixMilli(),
		})
		if err != nil {
			base.Fatalf("failed to block user: %s", err)
		}
		showJSONResponse(resp)
	},
}

var cmdUnblockUserSessions = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} api unblockuser [-s address] -email user",
	Short:       "Remove a temporary user session block",
	Long:        "Removes the admission block only; does not recreate users or old streams.",
	Run: func(cmd *base.Command, args []string) {
		setSharedFlags(cmd)
		email := cmd.Flag.String("email", "", "Authenticated user email")
		cmd.Flag.Parse(args)
		if *email == "" {
			base.Fatalf("email required")
		}
		conn, ctx, close := dialAPIServer()
		defer close()
		resp, err := command.NewUserSessionServiceClient(conn).UnblockUserSessions(ctx, &command.UnblockUserSessionsRequest{Email: *email})
		if err != nil {
			base.Fatalf("failed to unblock user: %s", err)
		}
		showJSONResponse(resp)
	},
}
