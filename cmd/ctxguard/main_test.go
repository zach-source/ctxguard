package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zach-source/ctxguard/internal/hook"
)

type stub []string

func (s stub) Secrets(string) []string { return s }

func found(secrets ...string) func() (hook.Scanner, error) {
	return func() (hook.Scanner, error) { return stub(secrets), nil }
}

func TestRun(t *testing.T) {
	for _, name := range []string{"CTXGUARD_ALLOW", "CTXGUARD_DEBUG", "CTXGUARD_DISABLE_REDACT"} {
		t.Setenv(name, "")
	}
	noScanner := func() (hook.Scanner, error) { return nil, errors.New("bad rules") }

	for name, c := range map[string]struct {
		payload        string
		scanner        func() (hook.Scanner, error)
		code           int
		stdout, stderr string // substring; "" means the stream must be empty
	}{
		"blocked read": {
			`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":".env"}}`,
			found(), 2, "", "op read",
		},
		"allowed read": {
			`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"a.go"}}`,
			found(), 0, "", "",
		},
		"redacted": {
			`{"hook_event_name":"PostToolUse","tool_response":{"stdout":"SEKRET"}}`,
			found("SEKRET"), 0, "[redacted:", "",
		},
		"clean": {
			`{"hook_event_name":"PostToolUse","tool_response":{"stdout":"ok"}}`,
			found(), 0, "", "",
		},
		"not redactable": {
			`{"hook_event_name":"PostToolUse","tool_response":{"n":98765}}`,
			found("98765"), 0, "additionalContext", "",
		},
		"failed call with a secret": {
			`{"hook_event_name":"PostToolUseFailure","tool_name":"Bash","error":"Exit code 1\nSEKRET"}`,
			found("SEKRET"), 0, `"hookEventName":"PostToolUseFailure"`, "",
		},
		"failed call, clean": {
			`{"hook_event_name":"PostToolUseFailure","tool_name":"Bash","error":"Exit code 1"}`,
			found(), 0, "", "",
		},
		// Fail open, but tell the user that redaction is off.
		"no scanner": {
			`{"hook_event_name":"PostToolUse","tool_response":{"stdout":"x"}}`,
			noScanner, 0, "bad rules", "",
		},
		"unparsable payload": {`{`, found(), 0, "", ""},
		"other event":        {`{"hook_event_name":"Stop"}`, noScanner, 0, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(strings.NewReader(c.payload), &stdout, &stderr, c.scanner); code != c.code {
				t.Errorf("exit code %d, want %d", code, c.code)
			}
			for stream, pair := range map[string][2]string{
				"stdout": {stdout.String(), c.stdout}, "stderr": {stderr.String(), c.stderr},
			} {
				got, want := pair[0], pair[1]
				if (want == "" && got != "") || !strings.Contains(got, want) {
					t.Errorf("%s = %q, want %q", stream, got, want)
				}
			}
			if stdout.Len() > 0 && !json.Valid(stdout.Bytes()) {
				t.Errorf("stdout must be JSON: %s", stdout.String())
			}
			if strings.Contains(stdout.String(), "SEKRET") {
				t.Errorf("the hook must not repeat the secret: %s", stdout.String())
			}
		})
	}
}

// A relative path belongs to the directory of the tool call.
func TestRunUsesThePayloadDirectory(t *testing.T) {
	t.Setenv("CTXGUARD_ALLOW", "")
	t.Chdir(t.TempDir()) // restores the directory that run changes
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".env", filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": dir,
		"tool_input": map[string]string{"command": "cat notes.txt"},
	})
	if code := run(bytes.NewReader(payload), &bytes.Buffer{}, &bytes.Buffer{}, found()); code != 2 {
		t.Errorf("exit code %d, want 2", code)
	}
}
