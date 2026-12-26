package convert

import (
	"fmt"
	"os"

	"github.com/xtls/xray-core/common/cmdarg"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/main/commands/base"

	"google.golang.org/protobuf/proto"
)

var cmdProtobuf = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} convert pb [-outpbfile file | -debug] [-type] [config file] ...",
	Short:       "Convert multiple json configs to protobuf",
	Long: `
Convert multiple configs to ProtoBuf. JSON, YAML and TOML can be used.

Arguments:

	-o file, -outpbfile file
		Write the ProtoBuf output (eg. mix.pb) to specified file location.

	-d, -debug
		Show mix.pb as JSON format.
		FOR DEBUGGING ONLY!
		DO NOT PASS THIS OUTPUT TO XRAY-CORE!

	-t, -type
		Inject type information into debug output.

Examples:

    {{.Exec}} convert pb -outpbfile output.pb config.json c1.json c2.json c3.json
    {{.Exec}} convert pb -debug mix.pb
	`,
	Run: executeConvertConfigsToProtobuf,
}

func executeConvertConfigsToProtobuf(cmd *base.Command, args []string) {
	var optFile string
	var optDump bool
	var optType bool

	cmd.Flag.StringVar(&optFile, "o", "", "")
	cmd.Flag.StringVar(&optFile, "outpbfile", "", "")
	cmd.Flag.BoolVar(&optDump, "d", false, "")
	cmd.Flag.BoolVar(&optDump, "debug", false, "")
	cmd.Flag.BoolVar(&optType, "t", false, "")
	cmd.Flag.BoolVar(&optType, "type", false, "")
	if err := cmd.Flag.Parse(args); err != nil || cmd.Flag.NArg() == 0 {
		cmd.Usage()
	}

	if optDump && optFile != "" {
		base.Fatalf("-debug and -outpbfile cannot be used together")
	}
	if !optDump && optFile == "" {
		base.Fatalf("-outpbfile not specified")
	}
	if format := core.GetFormat(optFile); format != "protobuf" && format != "" {
		base.Fatalf("-outpbfile followed by a possible original config.")
	}

	log.ReplaceWithSeverityLogger(log.Severity_Warning)
	pbConfig, err := core.LoadConfig("auto", cmdarg.Arg(cmd.Flag.Args()))
	if err != nil {
		base.Fatalf("failed to load config: %s", err)
	}

	if optDump {
		printJSON(pbConfig, optType)
		return
	}

	bytesConfig, err := proto.Marshal(pbConfig)
	if err != nil {
		base.Fatalf("failed to marshal proto config: %s", err)
	}
	if err := os.WriteFile(optFile, bytesConfig, 0o666); err != nil {
		base.Fatalf("failed to write proto file: %s", err)
	}
	_, err = fmt.Println("Output ProtoBuf file is ", optFile)
	base.CheckWrite(err)
}
