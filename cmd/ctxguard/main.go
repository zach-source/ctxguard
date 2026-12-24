// Command ctxguard is a Claude Code hook that keeps secrets out of the model's
// context. It reads one hook payload on stdin and either refuses the call
// (PreToolUse, exit 2) or hands back a rewritten result (PostToolUse, JSON on
// stdout). For a failed call (PostToolUseFailure) it can only warn. One binary
// serves all three events; the payload says which.
//
// It fails open, always. A hook that breaks tool calls when its own scanner is
// missing gets disabled, and a disabled guard protects nothing.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/zach-source/ctxguard/internal/hook"
)

func main() {
	os.Exit(run(os.Stdin, os.Stdout, os.Stderr, func() (hook.Scanner, error) { return hook.NewGitleaks() }))
}

// run handles one payload and returns the exit code.
func run(stdin io.Reader, stdout, stderr io.Writer, newScanner func() (hook.Scanner, error)) int {
	debug := func(format string, args ...any) {
		if os.Getenv("CTXGUARD_DEBUG") == "1" {
			fmt.Fprintf(stderr, "[ctxguard] "+format+"\n", args...)
		}
	}

	var payload hook.Payload
	if err := json.NewDecoder(stdin).Decode(&payload); err != nil {
		debug("unparsable payload (%v); passing through", err)
		return 0 // never break a tool call over our own parsing
	}

	event := payload.Event()
	switch event {
	case "PreToolUse":
		// A relative path in the call starts at the directory of the session.
		if payload.Cwd != "" {
			if err := os.Chdir(payload.Cwd); err != nil {
				debug("cannot use cwd (%v)", err)
			}
		}
		reason := hook.PreToolUse(payload)
		debug("pre tool=%s reason=%q", payload.ToolName, reason)
		if reason != "" {
			// exit 2 = blocked, stderr goes back to Claude
			fmt.Fprintln(stderr, hook.RefusalMessage(reason))
			return 2
		}

	case "PostToolUse", "PostToolUseFailure":
		scanner, err := newScanner()
		if err != nil {
			// Still fail open, but the user must know that redaction is off.
			warning, _ := json.Marshal(map[string]string{"systemMessage": fmt.Sprintf(
				"⚠️ ctxguard cannot start its scanner, so it does not redact tool output: %v", err)})
			fmt.Fprintln(stdout, string(warning))
			return 0
		}
		var result hook.Redaction
		if event == "PostToolUse" {
			result = hook.PostToolUse(payload.ToolResponse, scanner)
		} else {
			result = hook.PostToolUseFailure(payload.Error, scanner)
		}
		debug("post tool=%s secrets=%d missed=%d", payload.ToolName, result.Count, result.Missed)
		out, err := result.Output()
		if err != nil {
			debug("cannot encode output (%v); passing through", err)
			return 0
		}
		if out != nil {
			fmt.Fprintln(stdout, string(out))
		}
	}
	return 0
}
