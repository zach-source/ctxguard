package hook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/zricethezav/gitleaks/v8/detect"
)

// Scanner finds secrets in text. gitleaks is the real one; tests substitute
// their own so the replacement logic can be exercised with chosen findings.
type Scanner interface {
	Secrets(text string) []string
}

// Gitleaks scans with gitleaks' default ruleset, in-process.
//
// It is a maintained corpus of ~180 provider rules with allowlists for the
// documentation samples a hand-rolled regex set flags all day (AWS's own
// wJalrXUtnFEMI... example is allowlisted; ours would have blocked it).
// Building the detector compiles every rule, which is most of the ~16ms this
// costs - the scan itself is ~1ms at 20KB.
type Gitleaks struct{ detector *detect.Detector }

func NewGitleaks() (*Gitleaks, error) {
	d, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		return nil, err
	}
	return &Gitleaks{detector: d}, nil
}

// Secrets returns the distinct secret strings found, longest first.
//
// Longest first matters: findings overlap (a bare key is often reported
// alongside the longer string containing it), and replacing the short one
// first leaves a mangled fragment of the long one - with part of the secret
// still visible.
func (g *Gitleaks) Secrets(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range g.detector.DetectString(text) {
		if f.Secret != "" && !seen[f.Secret] {
			seen[f.Secret] = true
			out = append(out, f.Secret)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// token is the replacement for one secret: a stable, one-way hash.
//
// A hash rather than a fixed "***" so the same value redacts to the same
// token - Claude can still tell that the token in the log matches the one in
// the config, or that a value changed between runs, without ever holding it.
// CTXGUARD_SALT makes those tokens uncorrelatable across machines, which is
// worth setting if the underlying secrets are low-entropy enough to
// brute-force (a password, not a 40-char key).
func token(secret string) string {
	sum := sha256.Sum256([]byte(os.Getenv("CTXGUARD_SALT") + secret))
	return "[redacted:" + hex.EncodeToString(sum[:])[:12] + "]"
}

// Redaction is the outcome of scanning one tool result.
type Redaction struct {
	Updated json.RawMessage // rewritten result, nil when nothing changed
	Count   int             // secrets found
	Failed  bool            // found secrets but could not rewrite safely
}

// PostToolUse replaces every secret in a tool result with its hash.
//
// The scan runs over the serialized response rather than walking it: every
// tool has its own result shape (Bash has stdout/stderr, Read nests
// file.content, MCP servers do whatever they like) and a secret in any of them
// is a leak.
func PostToolUse(response json.RawMessage, scanner Scanner) Redaction {
	if len(response) == 0 || os.Getenv("CTXGUARD_DISABLE_REDACT") == "1" {
		return Redaction{}
	}
	serialized := string(response)
	secrets := scanner.Secrets(serialized)
	if len(secrets) == 0 {
		return Redaction{}
	}

	redacted := serialized
	for _, secret := range secrets {
		redacted = strings.ReplaceAll(redacted, secret, token(secret))
	}

	// A replacement that broke the JSON means the match straddled an escape.
	// Better to hand back the untouched result than a corrupt one - but the
	// caller has to say so, because a secret did get through.
	if !json.Valid([]byte(redacted)) {
		return Redaction{Count: len(secrets), Failed: true}
	}
	return Redaction{Updated: json.RawMessage(redacted), Count: len(secrets)}
}

// Output is the JSON Claude Code reads back from a PostToolUse hook.
func (r Redaction) Output() ([]byte, error) {
	plural := "s"
	if r.Count == 1 {
		plural = ""
	}
	return json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     "PostToolUse",
			"updatedToolOutput": r.Updated,
			"additionalContext": fmt.Sprintf(
				"%d secret%s in this output %s replaced with [redacted:<hash>]. The hash is "+
					"stable, so equal hashes mean equal values - but the value itself is gone. "+
					"Do not try to recover it; use `op read` if you need the real thing.",
				r.Count, plural, map[bool]string{true: "were", false: "was"}[r.Count != 1]),
		},
		"systemMessage": fmt.Sprintf("🔒 redacted %d secret%s from tool output", r.Count, plural),
	})
}

// FailureMessage warns Claude when secrets were found but left in place.
func (r Redaction) FailureMessage() string {
	return fmt.Sprintf(
		"%d secret(s) detected in this output but could not be redacted safely. "+
			"Treat the value(s) as sensitive: do not repeat, log, or write them anywhere.",
		r.Count)
}
