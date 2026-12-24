// Package hook implements the Claude Code hook events ctxguard serves.
//
// They exist because a tool result is permanent: it goes to the API, into the
// transcript on disk, and into every summary and compaction after it. There is
// no un-reading. PreToolUse is the last point where a call can be refused;
// PostToolUse is the last point where its output can be rewritten.
package hook

import (
	"encoding/json"
	"os"
	"strings"
)

// Payload is the subset of the hook input ctxguard reads. Claude Code sends
// considerably more; everything else is ignored on purpose so a schema
// addition upstream cannot break the parse.
type Payload struct {
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     map[string]any  `json:"tool_input"`
	ToolResponse  json.RawMessage `json:"tool_response"`
	Error         string          `json:"error"` // PostToolUseFailure only
	Cwd           string          `json:"cwd"`
}

// Event returns the event to handle. hook_event_name is authoritative; when it
// is absent (older payloads, hand-written tests) the shape decides - only a
// PostToolUse payload carries a tool_response.
func (p Payload) Event() string {
	if p.HookEventName != "" {
		return p.HookEventName
	}
	if len(p.ToolResponse) > 0 {
		return "PostToolUse"
	}
	return "PreToolUse"
}

// allowed reports whether text contains any CTXGUARD_ALLOW substring. The text
// is one path, or the part of a command that matched a rule, never the whole
// command: `ls testdata/ && cat .env` must not pass because of testdata/.
func allowed(text string) bool {
	for _, a := range strings.Split(os.Getenv("CTXGUARD_ALLOW"), ",") {
		if a = strings.TrimSpace(a); a != "" && strings.Contains(text, a) {
			return true
		}
	}
	return false
}
