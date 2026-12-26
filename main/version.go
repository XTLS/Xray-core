package main

import (
	"fmt"
	"strings"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/main/commands/base"
)

var cmdVersion = &base.Command{
	UsageLine: "{{.Exec}} version",
	Short:     "Show current version of Xray",
	Long: `Version prints the build information for Xray executables.
	`,
	Run: executeVersion,
}

func executeVersion(cmd *base.Command, args []string) {
	base.CheckWrite(printVersion())
}

func printVersion() error {
	_, err := fmt.Println(strings.Join(core.VersionStatement(), "\n"))
	return err
}
