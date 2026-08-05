// Command ctxguard is a Claude Code hook that keeps secrets out of the model's
// context. It reads one hook payload on stdin and either refuses the call
// (PreToolUse, exit 2) or hands back a rewritten result (PostToolUse, JSON on
// stdout). One binary serves both events; the payload says which.
//
// It fails open, always. A hook that breaks tool calls when its own scanner is
// missing gets disabled, and a disabled guard protects nothing.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/zach-source/ctxguard/internal/hook"
)

func debug(format string, args ...any) {
	if os.Getenv("CTXGUARD_DEBUG") == "1" {
		fmt.Fprintf(os.Stderr, "[ctxguard] "+format+"\n", args...)
	}
}

func main() {
	var payload hook.Payload
	if err := json.NewDecoder(os.Stdin).Decode(&payload); err != nil {
		debug("unparsable payload (%v); passing through", err)
		return // never break a tool call over our own parsing
	}

	switch payload.Event() {
	case "PreToolUse":
		reason := hook.PreToolUse(payload)
		debug("pre tool=%s reason=%q", payload.ToolName, reason)
		if reason != "" {
			// exit 2 = blocked, stderr goes back to Claude
			fmt.Fprintln(os.Stderr, hook.RefusalMessage(reason))
			os.Exit(2)
		}

	case "PostToolUse":
		scanner, err := hook.NewGitleaks()
		if err != nil {
			debug("no scanner (%v); passing output through", err)
			return
		}
		result := hook.PostToolUse(payload.ToolResponse, scanner)
		debug("post tool=%s secrets=%d failed=%v", payload.ToolName, result.Count, result.Failed)
		if result.Failed {
			fmt.Fprintln(os.Stderr, result.FailureMessage())
			return
		}
		if result.Updated == nil {
			return
		}
		out, err := result.Output()
		if err != nil {
			debug("cannot encode output (%v); passing through", err)
			return
		}
		fmt.Println(string(out))
	}
}
