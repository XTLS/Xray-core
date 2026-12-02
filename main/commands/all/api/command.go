package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/xtls/xray-core/main/commands/base"
)

var CmdAPI = &base.Command{
	UsageLine: "{{.Exec}} api [--server address] [--token token] [--json] <command>",
	Short:     "manage a running Xray instance",
	Long: `Manage a running Xray instance over HTTP or a Unix socket.

Commands:
  version | status | gc
  geodata reload
  inbounds list | get TAG | add JSON | put TAG JSON | rm TAG
  outbounds list | get TAG | add JSON | put TAG JSON | rm TAG | default [TAG]
  users list INBOUND [--email EMAIL] [--keyword KEYWORD]
  users count INBOUND | add INBOUND JSON | put INBOUND EMAIL JSON
  users rm INBOUND EMAIL | batch-delete INBOUND JSON
  rules list | add JSON | replace JSON | rm RULE | test JSON | watch
  balancers list | get TAG | put TAG JSON | rm TAG | override TAG [TARGET]
  stats traffic [-f] [--scope SCOPE] [--name NAME] [--interval-ms MS] | reset JSON
  stats counters [--pattern PATTERN] | reset-counters JSON
  stats online [EMAIL] [--detail] [--include-traffic] | reset-online
  observatory status [TAG] | probe [TAGS...]
  router default [TAG]
  dns query DOMAIN | clear | hosts [JSON]
  log config [JSON] | level LEVEL | restart | -f [--level LEVEL]
  policy get | set-level LEVEL JSON | rm-level LEVEL | set-system JSON
  raw METHOD /PATH [JSON]

JSON inputs accept literal JSON, @FILE, or - to read standard input.
Server accepts host:port, http(s)://host:port, or unix:/absolute/path.
Flags override XRAY_API_SERVER and XRAY_API_TOKEN. The default server is
127.0.0.1:10085. Use --json for compact JSON output or JSON lines in watch mode.
Counter patterns are substrings. Prefix a regular expression with regex:.
Rules test accepts resolveDns:false to skip DNS lookups.`,
	CustomFlags: true,
}

func init() {
	CmdAPI.Run = run
}

func run(cmd *base.Command, args []string) {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(os.Stdout, cmd.Long)
		return
	}
	options, args, err := parseOptions(args)
	if err != nil {
		base.Fatalf("%v", err)
	}
	request, err := buildRequest(args, options.query, os.Stdin)
	if err != nil {
		base.Fatalf("%v", err)
	}
	client, err := newClient(options.server, options.token)
	if err != nil {
		base.Fatalf("%v", err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	output := func(data []byte) error {
		return writeJSON(os.Stdout, data, options.json)
	}
	if request.watch {
		err = client.watch(ctx, request.path, output)
	} else {
		var payload []byte
		payload, err = client.call(ctx, request)
		if err == nil || (options.json && json.Valid(payload)) {
			if writeErr := output(payload); writeErr != nil {
				err = writeErr
			}
		}
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		base.Fatalf("%v", err)
	}
}

type cliOptions struct {
	server string
	token  string
	json   bool
	query  url.Values
}

func parseOptions(args []string) (cliOptions, []string, error) {
	o := cliOptions{server: os.Getenv("XRAY_API_SERVER"), token: os.Getenv("XRAY_API_TOKEN"), query: make(url.Values)}
	if o.server == "" {
		o.server = "127.0.0.1:10085"
	}
	positional := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "--") {
			positional = append(positional, arg)
			continue
		}
		key, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		switch key {
		case "json", "detail", "include-traffic":
			if !hasValue {
				value = "true"
			}
			if value != "true" && value != "false" {
				return o, nil, fmt.Errorf("--%s expects true or false", key)
			}
			if key == "json" {
				o.json = value == "true"
			} else {
				o.query.Set(key, value)
			}
			continue
		case "server", "token", "email", "keyword", "name", "scope", "pattern", "level", "interval-ms":
			if !hasValue {
				if i+1 == len(args) || strings.HasPrefix(args[i+1], "--") {
					return o, nil, fmt.Errorf("--%s requires a value", key)
				}
				i++
				value = args[i]
			}
		default:
			return o, nil, fmt.Errorf("unknown flag --%s", key)
		}
		switch key {
		case "server":
			o.server = value
		case "token":
			o.token = value
		default:
			o.query.Set(key, value)
		}
	}
	return o, positional, nil
}

type request struct {
	method string
	path   string
	body   []byte
	watch  bool
}

type operation struct {
	method       string
	path         string
	body         bool
	query        string
	optionalArg  string
	optionalBody bool
	listKey      string
	payloadKey   string
	watch        bool
}

func get(path string) operation {
	return operation{method: http.MethodGet, path: path}
}

func post(path string) operation {
	return operation{method: http.MethodPost, path: path, body: true}
}

func put(path string) operation {
	return operation{method: http.MethodPut, path: path, body: true}
}

func remove(path string) operation {
	return operation{method: http.MethodDelete, path: path}
}

const users = "/inbounds/{inbound}/users"

var operations = map[string]operation{
	"version":              get("/system/version"),
	"status":               get("/system/status"),
	"inbounds list":        get("/inbounds"),
	"inbounds get":         get("/inbounds/{tag}"),
	"inbounds add":         post("/inbounds"),
	"inbounds put":         put("/inbounds/{tag}"),
	"inbounds rm":          remove("/inbounds/{tag}"),
	"outbounds list":       get("/outbounds"),
	"outbounds get":        get("/outbounds/{tag}"),
	"outbounds add":        post("/outbounds"),
	"outbounds put":        put("/outbounds/{tag}"),
	"outbounds rm":         remove("/outbounds/{tag}"),
	"outbounds default":    {method: http.MethodGet, path: "/router/default-outbound", payloadKey: "tag"},
	"users list":           {method: http.MethodGet, path: users, query: "email keyword"},
	"users count":          get(users + "/count"),
	"users add":            post(users),
	"users put":            put(users + "/{email}"),
	"users rm":             remove(users + "/{email}"),
	"users batch-delete":   post(users + "/batch-delete"),
	"rules list":           get("/router/rules"),
	"rules add":            post("/router/rules"),
	"rules replace":        put("/router/rules"),
	"rules rm":             remove("/router/rules/{ruleTag}"),
	"rules test":           post("/router/test"),
	"rules watch":          {method: http.MethodGet, path: "/ws/routing", watch: true},
	"balancers list":       get("/router/balancers"),
	"balancers get":        get("/router/balancers/{tag}"),
	"balancers override":   {method: http.MethodPut, path: "/router/balancers/{tag}/override", payloadKey: "target"},
	"stats traffic":        {method: http.MethodGet, path: "/stats/traffic", query: "scope name"},
	"stats reset":          post("/stats/traffic/reset"),
	"stats counters":       {method: http.MethodGet, path: "/stats/counters", query: "pattern"},
	"stats reset-counters": post("/stats/counters/reset"),
	"stats online":         {method: http.MethodGet, path: "/stats/online", query: "detail include-traffic", optionalArg: "email"},
	"observatory status":   {method: http.MethodGet, path: "/observatory/status", optionalArg: "tag"},
	"log restart":          {method: http.MethodPost, path: "/log/restart"},
	"gc":                   {method: http.MethodPost, path: "/system/gc"},
	"geodata reload":       {method: http.MethodPost, path: "/geodata/reload"},
	"router default":       {method: http.MethodGet, path: "/router/default-outbound", payloadKey: "tag"},
	"balancers put":        put("/router/balancers/{tag}"),
	"balancers rm":         remove("/router/balancers/{tag}"),
	"observatory probe":    {method: http.MethodPost, path: "/observatory/probe", listKey: "tags"},
	"dns query":            {method: http.MethodPost, path: "/dns/query", payloadKey: "domain"},
	"dns clear":            {method: http.MethodPost, path: "/dns/cache/clear"},
	"dns hosts":            {method: http.MethodGet, path: "/dns/hosts", optionalBody: true},
	"log config":           {method: http.MethodGet, path: "/log/config", optionalBody: true},
	"log level":            {method: http.MethodPut, path: "/log/config", payloadKey: "loglevel"},
	"log -f":               {method: http.MethodGet, path: "/ws/logs", query: "level", watch: true},
	"stats traffic -f":     {method: http.MethodGet, path: "/ws/traffic", query: "scope name interval-ms", watch: true},
	"stats reset-online":   {method: http.MethodPost, path: "/stats/online/reset"},
	"policy get":           get("/policy"),
	"policy set-level":     put("/policy/levels/{level}"),
	"policy rm-level":      remove("/policy/levels/{level}"),
	"policy set-system":    put("/policy/system"),
}

func buildRequest(args []string, query url.Values, stdin io.Reader) (request, error) {
	if len(args) == 0 {
		return request{}, fmt.Errorf("missing API command. Run 'xray api help' for usage")
	}
	name, args := args[0], args[1:]
	if name == "raw" {
		if len(args) < 2 || len(args) > 3 || len(query) != 0 {
			return request{}, fmt.Errorf("usage: xray api raw METHOD /PATH [JSON]")
		}
		raw := request{method: strings.ToUpper(args[0]), path: args[1]}
		var err error
		if len(args) == 3 {
			raw.body, err = readJSON(args[2], stdin)
		}
		return raw, err
	}
	op, ok := operations[name]
	if !ok && len(args) > 0 {
		name, args = name+" "+args[0], args[1:]
		op, ok = operations[name]
	}
	if name == "stats traffic" && len(args) > 0 && args[0] == "-f" {
		name, args = name+" -f", args[1:]
		op, ok = operations[name]
	}
	if !ok {
		return request{}, fmt.Errorf("unknown API command. Run 'xray api help' for usage")
	}
	for key := range query {
		if !strings.Contains(" "+op.query+" ", " "+key+" ") {
			return request{}, fmt.Errorf("--%s is unavailable for %s", key, name)
		}
	}
	parts := strings.Split(op.path, "/")
	for i, part := range parts {
		if !strings.HasPrefix(part, "{") {
			continue
		}
		if len(args) == 0 || args[0] == "" {
			return request{}, fmt.Errorf("%s requires %s", name, strings.Trim(part, "{}"))
		}
		parts[i], args = escapeSegment(args[0]), args[1:]
	}
	result := request{method: op.method, path: "/v1" + strings.Join(parts, "/"), watch: op.watch}
	if op.optionalArg != "" && len(args) > 0 {
		if op.optionalArg == "email" {
			result.path += "/" + escapeSegment(args[0])
		} else {
			query.Set(op.optionalArg, args[0])
		}
		args = args[1:]
	}
	if op.listKey != "" && len(args) > 0 {
		result.body, _ = json.Marshal(map[string][]string{op.listKey: args})
		args = nil
	}
	if (op.payloadKey == "domain" || op.payloadKey == "loglevel") && len(args) == 0 {
		return request{}, fmt.Errorf("%s requires %s", name, op.payloadKey)
	}
	if op.payloadKey != "" && (len(args) > 0 || op.method == http.MethodPut) {
		value := ""
		if len(args) > 0 {
			value, args = args[0], args[1:]
		}
		if result.method == http.MethodGet {
			result.method = http.MethodPut
		}
		result.body, _ = json.Marshal(map[string]string{op.payloadKey: value})
	}
	if op.optionalBody && len(args) > 0 {
		result.method, op.body = http.MethodPut, true
	}
	if op.body {
		if len(args) == 0 {
			return request{}, fmt.Errorf("%s requires JSON", name)
		}
		data, err := readJSON(args[0], stdin)
		if err != nil {
			return request{}, err
		}
		result.body, args = data, args[1:]
	}
	if len(args) != 0 {
		return request{}, fmt.Errorf("too many arguments for %s", name)
	}
	for flag, parameter := range map[string]string{"interval-ms": "intervalMs", "include-traffic": "includeTraffic"} {
		if query.Has(flag) {
			query.Set(parameter, query.Get(flag))
			query.Del(flag)
		}
	}
	if len(query) != 0 {
		result.path += "?" + query.Encode()
	}
	return result, nil
}

func escapeSegment(s string) string {
	switch s {
	case ".":
		return "%2E"
	case "..":
		return "%2E%2E"
	default:
		return url.PathEscape(s)
	}
}

func readJSON(arg string, stdin io.Reader) ([]byte, error) {
	var input io.Reader = strings.NewReader(arg)
	if arg == "-" {
		input = stdin
	} else if path, ok := strings.CutPrefix(arg, "@"); ok {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		input = file
	}
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit || !json.Valid(data) {
		return nil, fmt.Errorf("input must be valid JSON no larger than 4 MiB")
	}
	return data, nil
}

func writeJSON(output io.Writer, data []byte, compact bool) error {
	var formatted bytes.Buffer
	var err error
	if compact {
		err = json.Compact(&formatted, data)
	} else {
		err = json.Indent(&formatted, data, "", "  ")
	}
	if err != nil {
		return fmt.Errorf("server returned invalid JSON")
	}
	formatted.WriteByte('\n')
	_, err = formatted.WriteTo(output)
	return err
}
