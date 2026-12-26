package api

import (
	"github.com/xtls/xray-core/app/observatory/command"
	"github.com/xtls/xray-core/main/commands/base"
)

var cmdProbeOutbounds = &base.Command{
	CustomFlags: true,
	UsageLine:   "{{.Exec}} api probeobs [--server=127.0.0.1:8080] [--timeout=3] <tag>...",
	Short:       "Probe selected outbounds immediately",
	Long: `Ask ObservatoryService to probe each named outbound once and wait for completion.
Only exact tags matching the configured subjectSelector are checked. Unknown
tags and duplicates are ignored. A completed probe can report an unhealthy
outbound. Use GetOutboundStatus to read the results.

Example:

    {{.Exec}} {{.LongName}} --server=127.0.0.1:8080 --timeout=10 proxy-a proxy-b
`,
	Run: executeProbeOutbounds,
}

func executeProbeOutbounds(cmd *base.Command, args []string) {
	setSharedFlags(cmd)
	cmd.Flag.Parse(args)
	if cmd.Flag.NArg() == 0 {
		base.Fatalf("outbound tag not specified")
	}
	conn, ctx, close := dialAPIServer()
	defer close()
	client := command.NewObservatoryServiceClient(conn)
	resp, err := client.ProbeOutbounds(ctx, &command.ProbeOutboundsRequest{Tags: cmd.Flag.Args()})
	if err != nil {
		base.Fatalf("failed to probe outbounds: %s", err)
	}
	showJSONResponse(resp)
}
