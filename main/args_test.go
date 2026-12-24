package main

import (
	"bytes"
	"context"
	"flag"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestGetArgsV4Compatible(t *testing.T) {
	origArgs := os.Args
	defer func() {
		os.Args = origArgs
	}()

	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "no args defaults to run",
			in:   []string{"xray"},
			want: []string{"xray", "run"},
		},
		{
			name: "empty command argument",
			in:   []string{"xray", ""},
			want: []string{"xray", ""},
		},
		{
			name: "empty command does not process later flags",
			in:   []string{"xray", "", "-version"},
			want: []string{"xray", "", "-version"},
		},
		{
			name: "empty command with config flag",
			in:   []string{"xray", "", "-c", "config.json"},
			want: []string{"xray", "", "-c", "config.json"},
		},
		{
			name: "v4 version flag",
			in:   []string{"xray", "-version"},
			want: []string{"xray", "version"},
		},
		{
			name: "v4 help flag",
			in:   []string{"xray", "-h"},
			want: []string{"xray", "help"},
		},
		{
			name: "v4 config flag",
			in:   []string{"xray", "-c", "config.json"},
			want: []string{"xray", "run", "-c", "config.json"},
		},
		{
			name: "run subcommand",
			in:   []string{"xray", "run", "-c", "config.json"},
			want: []string{"xray", "run", "-c", "config.json"},
		},
		{
			name: "version subcommand",
			in:   []string{"xray", "version"},
			want: []string{"xray", "version"},
		},
		{
			name: "help with empty topic",
			in:   []string{"xray", "help", ""},
			want: []string{"xray", "help", ""},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = append([]string(nil), tc.in...)
			got := getArgsV4Compatible()
			if !slices.Equal(got, tc.want) {
				t.Fatalf("getArgsV4Compatible(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCommandDispatch(t *testing.T) {
	if os.Getenv("XRAY_TEST_COMMAND_DISPATCH") == "1" {
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		main()
		os.Exit(0)
	}

	cases := []struct {
		name           string
		args           []string
		wantCode       int
		wantStdoutSub  string
		wantStderr     string
		wantEmptyOut   bool
		wantEmptyError bool
	}{
		{
			name:         "empty command",
			args:         []string{""},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray \"\": unknown command\nRun 'xray help' for usage.\n",
		},
		{
			name:         "empty command with trailing flag",
			args:         []string{"", "-version"},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray \"\": unknown command\nRun 'xray help' for usage.\n",
		},
		{
			name:         "unknown command with space",
			args:         []string{"foo bar"},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray \"foo bar\": unknown command\nRun 'xray help' for usage.\n",
		},
		{
			name:         "empty subcommand",
			args:         []string{"base64", ""},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray base64 \"\": unknown command\nRun 'xray help base64' for usage.\n",
		},
		{
			name:         "subcommand with space",
			args:         []string{"base64", "encode file"},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray base64 \"encode file\": unknown command\nRun 'xray help base64' for usage.\n",
		},
		{
			name:         "help empty topic",
			args:         []string{"help", ""},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray help \"\": unknown help topic. Run 'xray help'.\n",
		},
		{
			name:         "help empty subcommand topic",
			args:         []string{"help", "base64", ""},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray help base64 \"\": unknown help topic. Run 'xray help base64'.\n",
		},
		{
			name:         "subcommand help empty topic",
			args:         []string{"base64", "help", ""},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray help base64 \"\": unknown help topic. Run 'xray help base64'.\n",
		},
		{
			name:         "help subcommand topic with space",
			args:         []string{"help", "base64", "encode file"},
			wantCode:     2,
			wantEmptyOut: true,
			wantStderr:   "xray help base64 \"encode file\": unknown help topic. Run 'xray help base64'.\n",
		},
		{
			name:           "v4 version flag",
			args:           []string{"-version"},
			wantCode:       0,
			wantStdoutSub:  "Xray ",
			wantEmptyError: true,
		},
		{
			name:           "version subcommand",
			args:           []string{"version"},
			wantCode:       0,
			wantStdoutSub:  "Xray ",
			wantEmptyError: true,
		},
		{
			name:           "v4 help flag",
			args:           []string{"-h"},
			wantCode:       0,
			wantStdoutSub:  "Usage:",
			wantEmptyError: true,
		},
		{
			name:           "help version subcommand",
			args:           []string{"help", "version"},
			wantCode:       0,
			wantStdoutSub:  "usage: xray version",
			wantEmptyError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			args := append([]string{"-test.run=^TestCommandDispatch$", "--"}, tc.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "XRAY_TEST_COMMAND_DISPATCH=1")

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			err := cmd.Run()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (err=%v)\nstdout:\n%s\nstderr:\n%s", code, tc.wantCode, err, stdout.String(), stderr.String())
			}
			if tc.wantEmptyOut && stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdout.String())
			}
			if tc.wantEmptyError && stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", stderr.String())
			}
			if tc.wantStdoutSub != "" && !strings.Contains(stdout.String(), tc.wantStdoutSub) {
				t.Fatalf("stdout = %q, want substring %q", stdout.String(), tc.wantStdoutSub)
			}
			if tc.wantStderr != "" && stderr.String() != tc.wantStderr {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}
