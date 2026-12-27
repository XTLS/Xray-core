package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunConfigCommands(t *testing.T) {
	if os.Getenv("XRAY_TEST_CONFIG_COMMAND") == "1" {
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		main()
		return
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "config.yaml")
	script := filepath.Join(dir, "config.lua")
	binary := filepath.Join(dir, "config.pb")
	message := filepath.Join(dir, "user.tmsg")
	for path, body := range map[string]string{
		config:  "{}",
		script:  "{}",
		binary:  "",
		message: `{"type":"xray.app.dispatcher.Config","value":""}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.Open(script)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, tc := range []struct {
		name  string
		args  []string
		code  int
		input io.Reader
	}{
		{"format override", []string{"run", "-test", "-format", "json", "-c", config}, 0, nil},
		{"invalid extension", []string{"run", "-test", "-format", "json", "-c", script}, 23, nil},
		{"default command", []string{"-test", "-format", "json", "-c", script}, 23, nil},
		{"protobuf config", []string{"run", "-test", "-c", binary}, 0, nil},
		{"protobuf error", []string{"run", "-test", "-format", "protobuf", "-c", script}, 23, nil},
		{"merged source", []string{"run", "-test", "-format", "json", "-c", config, "-c", script}, 23, nil},
		{"dump", []string{"run", "-dump", "-c", config}, 0, nil},
		{"stdin pipe", []string{"run", "-test", "-c", "stdin:"}, 0, nil},
		{"stdin file", []string{"run", "-test", "-c", "stdin:"}, 0, file},
		{"convert json", []string{"convert", "json", message}, 0, nil},
		{"convert pb", []string{"convert", "pb", "-debug", config}, 0, nil},
		{"convert pb stdin", []string{"convert", "pb", "-debug", "stdin:"}, 0, file},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := append([]string{"-test.run=^TestRunConfigCommands$", "--"}, tc.args...)
			cmd := exec.CommandContext(ctx, os.Args[0], args...)
			cmd.Env = append(os.Environ(), "XRAY_TEST_CONFIG_COMMAND=1")
			cmd.Stdin = strings.NewReader("{}")
			if tc.input != nil {
				if _, err := file.Seek(0, io.SeekStart); err != nil {
					t.Fatal(err)
				}
				cmd.Stdin = tc.input
			}
			output, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != tc.code {
				t.Fatalf("exit code = %d, want %d: %v\n%s", code, tc.code, err, output)
			}
			if tc.code == 23 && !strings.Contains(string(output), "failed to load config files") {
				t.Fatalf("missing config error:\n%s", output)
			}
		})
	}
}

func TestConvertOutputIntegrity(t *testing.T) {
	if os.Getenv("XRAY_TEST_CONFIG_COMMAND") == "1" {
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		main()
		return
	}
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	message := filepath.Join(dir, "user.tmsg")
	for path, body := range map[string]string{
		config:  `{"log":{"logLevel":"debug"}}`,
		message: `{"type":"xray.app.dispatcher.Config","value":""}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args []string, stdout *bytes.Buffer, stdoutFile *os.File) (int, string, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestConvertOutputIntegrity$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "XRAY_TEST_CONFIG_COMMAND=1")
		var stderr bytes.Buffer
		if stdoutFile != nil {
			cmd.Stdout = stdoutFile
		} else {
			cmd.Stdout = stdout
		}
		cmd.Stderr = &stderr
		_ = cmd.Run()
		if cmd.ProcessState == nil {
			t.Fatal("process did not start")
		}
		return cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()
	}

	t.Run("reject extra convert json arguments", func(t *testing.T) {
		var out bytes.Buffer
		code, stdout, stderr := run([]string{"convert", "json", "-type", message, message}, &out, nil)
		if code == 0 {
			t.Fatalf("exit code = 0, want non-zero:\n%s", stderr)
		}
		if stdout != "" {
			t.Fatalf("stdout should stay empty, got:\n%s", stdout)
		}
		if !strings.Contains(stderr, "too many input arguments") {
			t.Fatalf("stderr does not explain the extra argument:\n%s", stderr)
		}
	})

	t.Run("convert pb debug writes file and pure json", func(t *testing.T) {
		outFile := filepath.Join(dir, "release.pb")
		var out bytes.Buffer
		code, stdout, stderr := run([]string{"convert", "pb", "-debug", "-o", outFile, config}, &out, nil)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0:\n%s", code, stderr)
		}
		if info, err := os.Stat(outFile); err != nil || info.Size() == 0 {
			t.Fatalf("output proto file was not created: %v", err)
		}
		if !json.Valid([]byte(stdout)) {
			t.Fatalf("stdout is not pure JSON:\n%s", stdout)
		}
		if strings.Contains(stdout, "Reading config") {
			t.Fatalf("config log leaked into stdout:\n%s", stdout)
		}
	})

	t.Run("failed create does not announce output", func(t *testing.T) {
		missing := filepath.Join(dir, "missing", "output.pb")
		var out bytes.Buffer
		code, stdout, stderr := run([]string{"convert", "pb", "-o", missing, config}, &out, nil)
		if code == 0 {
			t.Fatal("exit code = 0, want non-zero")
		}
		if stdout != "" {
			t.Fatalf("stdout should stay empty, got:\n%s", stdout)
		}
		if strings.Contains(stdout, "Output ProtoBuf file is") {
			t.Fatalf("failed creation announced the output path:\n%s", stdout)
		}
		if !strings.Contains(stderr, "failed to create proto file") {
			t.Fatalf("stderr missing creation error:\n%s", stderr)
		}
	})

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"convert json", []string{"convert", "json", "-type", message}},
		{"convert pb debug", []string{"convert", "pb", "-debug", config}},
	} {
		t.Run("stdout write failure "+tc.name, func(t *testing.T) {
			sinkPath := filepath.Join(dir, "sink.txt")
			if err := os.WriteFile(sinkPath, []byte("unchanged"), 0o600); err != nil {
				t.Fatal(err)
			}
			sink, err := os.Open(sinkPath)
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			code, _, stderr := run(tc.args, nil, sink)
			if code == 0 {
				t.Fatalf("exit code = 0 when stdout rejected the write:\n%s", stderr)
			}
			if !strings.Contains(stderr, "failed to write") {
				t.Fatalf("stderr missing write failure:\n%s", stderr)
			}
		})
	}
}
