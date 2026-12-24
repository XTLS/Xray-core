package convert

import (
	"encoding/json"
	"fmt"
	"io"

	creflect "github.com/xtls/xray-core/common/reflect"
	cserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/main/commands/base"
	"github.com/xtls/xray-core/main/confloader"
)

var cmdJson = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} convert json [-type] [stdin: | typedMessage file]",
	Short:       "Convert typedMessage to json",
	Long: `
Convert ONE typedMessage to json.

Where typedMessage file need to be in the following format:

{
  "type": "xray.proxy.shadowsocks.Account",
  "value": "CgMxMTEQBg=="
}

Arguments:

	-t, -type
		Inject type infomation.

Examples:

    {{.Exec}} convert json user.tmsg
	`,
	Run: executeTypedMessageToJson,
}

func executeTypedMessageToJson(cmd *base.Command, args []string) {
	var injectTypeInfo bool
	cmd.Flag.BoolVar(&injectTypeInfo, "t", false, "")
	cmd.Flag.BoolVar(&injectTypeInfo, "type", false, "")
	if err := cmd.Flag.Parse(args); err != nil || cmd.Flag.NArg() != 1 {
		cmd.Usage()
	}

	reader, err := confloader.LoadConfig(cmd.Flag.Arg(0))
	if err != nil {
		base.Fatalf("failed to load config: %s", err)
	}

	b, err := io.ReadAll(reader)
	if err != nil {
		base.Fatalf("failed to read config: %s", err)
	}

	tm := cserial.TypedMessage{}
	if err = json.Unmarshal(b, &tm); err != nil {
		base.Fatalf("failed to unmarshal config: %s", err)
	}

	printJSON(&tm, injectTypeInfo)
}

func printJSON(v any, injectTypeInfo bool) {
	j, ok := creflect.MarshalToJson(v, injectTypeInfo)
	if !ok {
		base.Fatalf("failed to marshal %T to JSON", v)
	}
	_, err := fmt.Println(j)
	base.CheckWrite(err)
}
