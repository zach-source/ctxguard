package hook

import (
	"fmt"
	"regexp"
	"strings"
)

// secretPaths matches files whose whole purpose is to hold a credential.
// Anchored at a path separator or string start so "environment.nix" and
// "keyring.py" stay readable - an over-eager blocklist is one the user turns
// off entirely, which protects nothing.
var secretPaths = regexp.MustCompile(`(?i)(^|/)(` +
	`\.env(\.[\w.-]+)?` + // .env, .env.local, .env.production
	`|\.netrc|\.pgpass|\.npmrc|\.pypirc|\.dockercfg` +
	`|credentials(\.json)?` +
	// conventionally prefixed by project or vendor:
	// gcp-service-account.json, myapp_client_secret.json
	`|[\w.-]*client[-_]secret[\w.-]*\.json` +
	`|[\w.-]*service[-_]account[\w.-]*\.json` +
	`|id_(rsa|dsa|ecdsa|ed25519)` +
	// `*` so a Grep glob like "*.pem" is caught, not just a literal name
	`|[\w.*-]+\.(pem|key|p12|pfx|jks|keystore|kdbx)` +
	`|kubeconfig|\.kube/config` +
	`|secrets?\.(ya?ml|json|toml|env)` +
	`)$`)

// .env.example and friends are templates - blocking them is pure friction.
var templateSuffix = regexp.MustCompile(`(?i)\.(example|sample|template|dist|tmpl)$`)

// Shell that dumps the environment wholesale. Bare `env`/`printenv` only -
// `env FOO=1 cmd` sets a variable and prints nothing.
var commandPatterns = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(`(^|[;&|]\s*)(env|printenv)\s*($|[;&|>])`), "dumps the whole environment"},
	{regexp.MustCompile(`(^|[;&|]\s*)export\s+-p\b`), "dumps exported variables"},
	{regexp.MustCompile(`\bsecurity\s+find-(generic|internet)-password\b.*\s-w\b`), "prints a keychain secret"},
	{regexp.MustCompile(`\bhistory\b\s*($|[;&|>])`), "shell history often contains pasted secrets"},
}

// Tools whose result is file content the model then sees.
var readTools = map[string]bool{
	"Read": true, "Edit": true, "MultiEdit": true, "NotebookRead": true,
	"NotebookEdit": true, "Grep": true, "Glob": true,
}

// commandToken splits a shell command into path-ish tokens.
var commandToken = regexp.MustCompile(`[\w./~$@-]+`)

// secretPath reports whether path names a credential file.
func secretPath(path string) bool {
	if path == "" || allowed(path) {
		return false
	}
	path = strings.TrimRight(path, "/")
	if templateSuffix.MatchString(path) {
		return false
	}
	return secretPaths.MatchString(path)
}

// PreToolUse returns a refusal reason, or "" to let the call through.
//
// Claude Code's own permissions.deny covers the simple file cases natively, but
// it is per-project config repeated everywhere, and it cannot see into a Bash
// command: `cat .env`, `env`, `cat ~/.ssh/id_ed25519` all bypass Read entirely.
//
// Deliberately NOT blocked: `op read` / `op item get`. Fetching a secret
// through 1Password is how this machine is supposed to reach one; gating it
// would break the documented workflow.
func PreToolUse(p Payload) string {
	if readTools[p.ToolName] {
		// Read/Edit use file_path; Grep/Glob use path, and Grep can also name
		// a secret file through its glob filter.
		for _, field := range []string{"file_path", "path", "notebook_path", "glob"} {
			if value, ok := p.ToolInput[field].(string); ok && secretPath(value) {
				return fmt.Sprintf("%s targets %s, which holds credentials", p.ToolName, value)
			}
		}
		return ""
	}

	if p.ToolName == "Bash" {
		command, _ := p.ToolInput["command"].(string)
		if command == "" || allowed(command) {
			return ""
		}
		for _, token := range commandToken.FindAllString(command, -1) {
			if secretPath(strings.ReplaceAll(token, "~", "")) {
				return fmt.Sprintf("the command reads %s, which holds credentials", token)
			}
		}
		for _, p := range commandPatterns {
			if p.re.MatchString(command) {
				return "the command " + p.why
			}
		}
	}
	return ""
}

// RefusalMessage is what Claude reads back on a block. It names the sanctioned
// alternative, or the model simply retries the same call a different way.
func RefusalMessage(reason string) string {
	return fmt.Sprintf(
		"Blocked: %s. Reading it would copy the secret into the transcript permanently.\n"+
			"Use `op read op://...` for the value, reference the variable by name ($VAR) "+
			"without printing it, or read the .example template to learn the shape.\n"+
			"If this file genuinely holds no secret, set CTXGUARD_ALLOW to a substring of its path.",
		reason)
}
