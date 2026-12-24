package hook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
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
	Count   int             // secrets replaced
	Missed  int             // secrets found but left in place
	Failed  bool            // Missed is not zero
	Event   string          // hook event to answer, "" means PostToolUse
}

func redactionOff() bool { return os.Getenv("CTXGUARD_DISABLE_REDACT") == "1" }

// jsonString matches one string in valid JSON, where a quote has no other use.
var jsonString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// decode returns the text of a JSON string.
func decode(literal string) (string, bool) {
	var text string
	err := json.Unmarshal([]byte(literal), &text)
	return text, err == nil
}

// encode returns text as a JSON string. It keeps "<", ">" and "&" as they are.
func encode(text string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(text) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}

// PostToolUse replaces every secret in a tool result with its hash.
//
// The rewrite covers every JSON string rather than named fields: every tool has
// its own result shape (Bash has stdout/stderr, Read nests file.content, MCP
// servers do whatever they like) and a secret in any of them is a leak.
//
// It scans two forms of the result. The decoded strings are necessary because
// JSON writes a newline as \n, and that "n" hides a secret from a rule that
// starts at a word boundary. The serialized form is necessary because some
// rules use the key: {"api_key": "..."}.
//
// ponytail: JSON inside a string is decoded one level only. Decode again here
// if an MCP server that returns such text leaks a secret.
func PostToolUse(response json.RawMessage, scanner Scanner) Redaction {
	if len(response) == 0 || redactionOff() {
		return Redaction{}
	}
	serialized := string(response)
	var texts []string
	for _, literal := range jsonString.FindAllString(serialized, -1) {
		if text, ok := decode(literal); ok {
			texts = append(texts, text)
		}
	}

	found := scanner.Secrets(strings.Join(texts, "\n"))
	for _, secret := range scanner.Secrets(serialized) {
		// A finding in this form is escaped, and can end inside an escape.
		if text, ok := decode(`"` + strings.TrimRight(secret, `\`) + `"`); ok && text != "" {
			secret = text
		}
		found = append(found, secret)
	}

	// A secret that is not in one string is a number, or a match across two
	// strings. A replacement there would corrupt the JSON, so it stays, and the
	// caller has to say so.
	var r Redaction
	var secrets []string
	seen := map[string]bool{}
	for _, secret := range found {
		if seen[secret] {
			continue
		}
		seen[secret] = true
		if inAny(texts, secret) {
			secrets = append(secrets, secret)
		} else {
			r.Missed++
		}
	}
	r.Count, r.Failed = len(secrets), r.Missed > 0
	if r.Count == 0 {
		return r
	}

	// Longest first, for the same reason as in Gitleaks.Secrets.
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	r.Updated = json.RawMessage(jsonString.ReplaceAllStringFunc(serialized, func(literal string) string {
		text, ok := decode(literal)
		if !ok {
			return literal
		}
		clean := text
		for _, secret := range secrets {
			clean = strings.ReplaceAll(clean, secret, token(secret))
		}
		if clean == text {
			return literal
		}
		return encode(clean)
	}))
	return r
}

func inAny(texts []string, secret string) bool {
	for _, text := range texts {
		if strings.Contains(text, secret) {
			return true
		}
	}
	return false
}

// PostToolUseFailure scans the error text of a failed call. Claude Code does
// not let a hook replace that text, so the only possible action is a warning.
func PostToolUseFailure(text string, scanner Scanner) Redaction {
	if text == "" || redactionOff() {
		return Redaction{}
	}
	n := len(scanner.Secrets(text))
	return Redaction{Missed: n, Failed: n > 0, Event: "PostToolUseFailure"}
}

// Output is the JSON Claude Code reads back, or nil if there is nothing to say.
// The warning is in it because Claude does not see stderr from exit code 0.
func (r Redaction) Output() ([]byte, error) {
	if r.Count == 0 && !r.Failed {
		return nil, nil
	}
	specific := map[string]any{"hookEventName": "PostToolUse"}
	if r.Event != "" {
		specific["hookEventName"] = r.Event
	}
	var context, system []string
	if r.Count > 0 {
		plural, verb := "s", "were"
		if r.Count == 1 {
			plural, verb = "", "was"
		}
		specific["updatedToolOutput"] = r.Updated
		context = append(context, fmt.Sprintf(
			"%d secret%s in this output %s replaced with [redacted:<hash>]. The hash is "+
				"stable, so equal hashes mean equal values - but the value itself is gone. "+
				"Do not try to recover it; use `op read` if you need the real thing.",
			r.Count, plural, verb))
		system = append(system, fmt.Sprintf("🔒 redacted %d secret%s from tool output", r.Count, plural))
	}
	if r.Failed {
		context = append(context, r.FailureMessage())
		system = append(system, fmt.Sprintf("⚠️ ctxguard could not redact %d secret(s) in tool output", r.Missed))
	}
	specific["additionalContext"] = strings.Join(context, "\n")
	return json.Marshal(map[string]any{
		"hookSpecificOutput": specific,
		"systemMessage":      strings.Join(system, "\n"),
	})
}

// FailureMessage warns Claude when secrets were found but left in place.
func (r Redaction) FailureMessage() string {
	return fmt.Sprintf(
		"%d secret(s) detected in this output but could not be redacted safely. "+
			"Treat the value(s) as sensitive: do not repeat, log, or write them anywhere.",
		r.Missed)
}
