package all

import (
	"github.com/xtls/xray-core/main/commands/all/api"
	"github.com/xtls/xray-core/main/commands/all/base64"
	"github.com/xtls/xray-core/main/commands/all/convert"
	"github.com/xtls/xray-core/main/commands/all/service"
	// TODO: Restore this import and lua.CmdLua when Lua privileged signature authorization is re-enabled.
	// "github.com/xtls/xray-core/main/commands/all/lua"
	"github.com/xtls/xray-core/main/commands/all/tls"
	"github.com/xtls/xray-core/main/commands/base"
)

// Commands contains the additional top-level Xray commands.
var Commands = []*base.Command{
	api.CmdAPI,
	base64.CmdBase64,
	service.CmdService,
	convert.CmdConvert,
	// lua.CmdLua,
	tls.CmdTLS,
	cmdUUID,
	cmdX25519,
	// cmdEd25519,
	cmdWG,
	cmdMLDSA65,
	cmdMLKEM768,
	cmdVLESSEnc,
}
