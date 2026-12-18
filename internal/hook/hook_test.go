package hook

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The developer shell can set CTXGUARD_ALLOW. Each test that needs it sets it.
func TestMain(m *testing.M) {
	os.Unsetenv("CTXGUARD_ALLOW")
	os.Exit(m.Run())
}

func pre(t *testing.T, tool string, input map[string]any) string {
	t.Helper()
	return PreToolUse(Payload{ToolName: tool, ToolInput: input})
}

func TestBlocksCredentialFiles(t *testing.T) {
	for _, path := range []string{
		"/repo/.env", ".env.production", "~/.ssh/id_ed25519",
		"/etc/ssl/private/server.key", "certs/client.pem", "~/.aws/credentials",
		"gcp-service-account.json", "/home/me/.netrc", "deploy/secrets.yaml",
		"~/.kube/config",
	} {
		if pre(t, "Read", map[string]any{"file_path": path}) == "" {
			t.Errorf("Read %s should be blocked", path)
		}
	}
}

func TestBlocksShellRoutesDenyRulesCannotSee(t *testing.T) {
	for _, cmd := range []string{
		"cat .env",
		"grep -r AWS ~/.aws/credentials",
		"ls -l && cat ../app/.env.local | head",
		"env",
		"printenv | sort",
		"export -p",
		"security find-generic-password -s foo -w",
	} {
		if pre(t, "Bash", map[string]any{"command": cmd}) == "" {
			t.Errorf("Bash %q should be blocked", cmd)
		}
	}
}

func TestBlocksGrepAndGlobReach(t *testing.T) {
	if pre(t, "Grep", map[string]any{"pattern": "KEY", "path": "/repo/.env"}) == "" {
		t.Error("Grep into a .env should be blocked")
	}
	if pre(t, "Grep", map[string]any{"pattern": "x", "path": "/repo", "glob": "*.pem"}) == "" {
		t.Error("a *.pem glob should be blocked")
	}
}

// REGRESSION: the pattern is anchored at a path boundary, so ordinary files
// whose names merely contain a secret-ish word must stay readable. An
// over-eager blocklist is one the user turns off entirely, which protects
// nothing.
func TestDoesNotBlockOrdinaryFiles(t *testing.T) {
	for _, path := range []string{
		"home/ztaylor/features/cli/environment.nix",
		"src/keyring.py",
		"docs/credentials-howto.md",
		"app/envelope.ts",
		"monkey.pem.md",
		".env.example",
		"config/secrets.yaml.sample",
	} {
		if reason := pre(t, "Read", map[string]any{"file_path": path}); reason != "" {
			t.Errorf("Read %s must be allowed, got %q", path, reason)
		}
	}
}

func TestDoesNotBlockLegitimateCommands(t *testing.T) {
	for _, cmd := range []string{
		"env FOO=1 make test", // sets a variable, prints nothing
		"nix develop --command env FOO=bar ./run.sh",
		"op read 'op://Private/GitHub Token/token'", // the sanctioned path
		"git status",
	} {
		if reason := pre(t, "Bash", map[string]any{"command": cmd}); reason != "" {
			t.Errorf("Bash %q must be allowed, got %q", cmd, reason)
		}
	}
}

// The pair ctxguard cannot currently tell apart: a command that READS a
// kubeconfig copies credentials into the transcript permanently, while a
// command that hands the same path to kubectl prints nothing at all. Both
// mention the file, so a blocklist that only asks "is any token a secret
// path?" gets one of them wrong whichever way it answers. It has to look at
// the verb, and at the position the path appears in.
func TestKubeconfigReadVsReference(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		block bool
		why   string
	}{
		// Reference: the path is plumbing, consumed by a tool that prints nothing.
		{"KUBECONFIG=.kube/ctx1 kubectl get pods", false, "setting the variable is not reading the file"},
		{"export KUBECONFIG=$HOME/.kube/ctx1; kubectl top nodes", false, "exporting it is not reading it either"},
		{"KUBECONFIG=.kube/ctx1 kubectl config current-context", false, "current-context prints a name, not a credential"},
		{"kubectl --kubeconfig ~/.kube/ctx1 get pods", false, "--kubeconfig hands a path to a consumer"},
		// The same command with the conventional filename. It passes today only
		// because "ctx1" happens to match nothing - the flag has to be what
		// allows it, or the fix is still keyed on the name.
		{"kubectl --kubeconfig ~/.kube/config get pods", false, "--kubeconfig hands over a path whatever it is named"},
		{"unset KUBECONFIG", false, "naming a variable is not reading the file it points at"},
		{"echo ${KUBECONFIG}", false, "printing the path is not printing the contents"},

		// Read: the bytes land in the transcript.
		{"cat ~/.kube/ctx1", true, "cat prints the credential"},
		{"less ~/.kube/ctx1", true, "less prints the credential"},
		{`cat "$KUBECONFIG"`, true, "reading through the variable is still reading"},
		{"KUBECONFIG=.kube/ctx1 kubectl config view --raw", true, "--raw prints every credential in the file"},
	} {
		reason := pre(t, "Bash", map[string]any{"command": c.cmd})
		switch {
		case c.block && reason == "":
			t.Errorf("Bash %q must be blocked - %s", c.cmd, c.why)
		case !c.block && reason != "":
			t.Errorf("Bash %q must be allowed (%s), got %q", c.cmd, c.why, reason)
		}
	}
}

// kubeconfig was not the only entry the confusion reached. Three
// alternatives in secretPaths can match a token with no dot and no slash -
// credentials, id_rsa and friends, kubeconfig - which is exactly the shape of
// a shell variable name, and every entry can appear in a plumbing position.
// The fix is not keyed on kube, so it has to hold for these too.
func TestReadVsReferenceIsNotKubeSpecific(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		block bool
	}{
		{"unset CREDENTIALS", false},
		{"unset ID_RSA", false},
		{"echo ${CREDENTIALS}", false},
		{"cat $CREDENTIALS", true},
		{"head $ID_RSA", true},
		{"AWS_SHARED_CREDENTIALS_FILE=~/.aws/credentials aws s3 ls", false},
		{"npm --config ~/.npmrc ls", false},
		// the same files, read rather than referenced
		{"cat ~/.aws/credentials", true},
		{"cat ~/.npmrc", true},
	} {
		reason := pre(t, "Bash", map[string]any{"command": c.cmd})
		switch {
		case c.block && reason == "":
			t.Errorf("Bash %q reads a credential and must be blocked", c.cmd)
		case !c.block && reason != "":
			t.Errorf("Bash %q only references one, got %q", c.cmd, reason)
		}
	}
}

// ':' joined the token charset so a merged KUBECONFIG stays one token. That
// is also how a docker mount and an scp target are written, and there the
// parts are what name a file.
func TestColonSeparatedPaths(t *testing.T) {
	if reason := pre(t, "Bash", map[string]any{
		"command": "KUBECONFIG=~/.kube/ctx1:~/.kube/ctx2 kubectl get pods",
	}); reason != "" {
		t.Errorf("merging two kube configs prints neither, got %q", reason)
	}
	for _, cmd := range []string{
		"docker run -v ~/.aws/credentials:/creds alpine",
		"scp host:~/.ssh/id_rsa .",
	} {
		if pre(t, "Bash", map[string]any{"command": cmd}) == "" {
			t.Errorf("Bash %q should be blocked; a colon must not hide the path", cmd)
		}
	}
}

// A kube context flag takes a context name, a key in the kubeconfig. Teams
// often name a context for its file, so the name can look like a secret path.
// The exemption covers only that one value. A path, a variable, another
// argument, or a read in another command segment still gets the normal check.
func TestKubeContextFlag(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		block bool
		why   string
	}{
		// Default context: no flag, kubectl uses current-context.
		{"kubectl get pods", false, "default context"},
		{"KUBECONFIG=~/.kube/ctx1 kubectl get pods -A", false, "default context from a kubeconfig"},
		{"kubectl config current-context", false, "prints the context name"},
		{"helm list", false, "default context for helm"},

		// Explicit context, separate and equals forms, quoted and not.
		{"kubectl --context prod get pods", false, "plain name"},
		{"kubectl --context=prod get pods", false, "equals form"},
		{"kubectl --context fake-prod.kubeconfig get pods", false, "a name that looks like a file"},
		{"kubectl --context=fake-prod.kubeconfig get pods", false, "equals form of the same"},
		{`kubectl --context "fake-prod.kubeconfig" get pods`, false, "double-quoted"},
		{"kubectl --context='fake-prod.kubeconfig' get pods", false, "equals form, single-quoted"},
		{"kubectl get pods --context secrets.yaml -n web", false, "flag after the subcommand"},
		{"helm --kube-context fake-admin.kubeconfig list", false, "helm separate form"},
		{"helm --kube-context=credentials list", false, "helm equals form"},
		{"KUBECONFIG=~/.kube/ctx1 kubectl --context fake.kubeconfig get ns", false, "with a kubeconfig variable"},
		{"kubectl --kubeconfig ~/.kube/ctx1 --context fake.kubeconfig get ns", false, "with a kubeconfig flag"},

		// The value is a path or a variable, not a name: normal check.
		{"kubectl --context ~/.kube/fake-prod get pods", true, "path under .kube"},
		{"kubectl --context=~/.kube/fake-prod get pods", true, "equals form of a path"},
		{"kubectl --context /tmp/fake.kubeconfig get pods", true, "absolute path"},
		{"kubectl --context=./.env get pods", true, "relative path"},
		{`cat --context $KUBECONFIG`, true, "a variable read by cat"},

		// Only the flag value is exempt, not other arguments.
		{"kubectl --context prod cat .env", true, "the next argument after the value"},
		{"kubectl --context prod -f secrets.yaml get pods", true, "a file argument"},
		{"kubectl --context=prod apply -f .env", true, "a file argument after the equals form"},
		{"kubectl --context '' .env", true, "an empty value does not exempt the next token"},
		{"kubectl --context= .env", true, "an empty equals value"},
		{`kubectl --context "prod .env"`, true, "a quoted value with a space is not one name"},

		// Only kube tools: other verbs have a --context flag that reads files.
		{"diff --context fake.kubeconfig b.txt", true, "diff prints the files"},
		{"cat --context fake.kubeconfig", true, "cat with a fake flag"},
		{"sudo kubectl --context fake.kubeconfig get pods", true, "a wrapper hides the kube tool"},

		// Shell boundaries: the value is the next shell word only.
		{"kubectl get pods --context; cat .env", true, "semicolon"},
		{"kubectl get pods --context && cat fake.kubeconfig", true, "and-list"},
		{"kubectl get pods --context || cat fake.kubeconfig", true, "or-list"},
		{"kubectl get pods --context | cat fake.kubeconfig", true, "pipe"},
		{"kubectl get pods --context & cat fake.kubeconfig", true, "background"},
		{"kubectl get pods --context\ncat fake.kubeconfig", true, "newline"},
		{"kubectl get pods --context < .env", true, "input redirection"},
		{"kubectl get pods --context <.env", true, "input redirection, no blank"},
		{"kubectl get pods --context > .env", true, "output redirection"},
		{"kubectl get pods --context 2> fake.kubeconfig", true, "a number is the value, the file is not"},
		{"kubectl --context $(cat fake.kubeconfig) get pods", true, "command substitution"},
		{"kubectl --context `cat fake.kubeconfig` get pods", true, "backquote substitution"},
		{"kubectl --context <(cat fake.kubeconfig) get pods", true, "process substitution"},
		{"kubectl --context prod get pods; cat fake.kubeconfig", true, "a read in the next command"},
		{"kubectl --context fake.kubeconfig get pods && cat fake.kubeconfig", true, "same name, read later"},
		{"kubectl --context fake.kubeconfig get pods | tee .env", true, "pipe into a write"},
		{"cat fake.kubeconfig | kubectl --context prod apply -f -", true, "a read before the kube tool"},
		{"kubectl --context fake.kubeconfig config view --raw", true, "--raw still prints credentials"},
	} {
		reason := pre(t, "Bash", map[string]any{"command": c.cmd})
		switch {
		case c.block && reason == "":
			t.Errorf("Bash %q must be blocked - %s", c.cmd, c.why)
		case !c.block && reason != "":
			t.Errorf("Bash %q must be allowed (%s), got %q", c.cmd, c.why, reason)
		}
	}
}

// Multi-cluster setups keep one file per cluster under ~/.kube, named for the
// cluster and often with no extension. Every one is a full credential, and no
// naming rule catches them - only the location does. The exceptions are the
// discovery caches and the kubectx/kubens state files, whose contents are a
// context name and some JSON about API groups.
func TestKubeDirectoryCoverage(t *testing.T) {
	for _, c := range []struct {
		path  string
		block bool
	}{
		{"~/.kube/config", true},
		{"~/.kube/ctx1", true},
		{"~/.kube/k0s-staging.yaml", true},
		{"~/.kube/zcloud-edge-01", true}, // no extension at all
		{"~/.kube/config.bak.20260408", true},
		{"~/.kube/agentctl-cftest.kubeconfig", true},
		{"/tmp/prod.kubeconfig", true}, // and named as one outside ~/.kube
		{"~/.kube/cache/discovery/example.com_443/serverresources.json", false},
		{"~/.kube/http-cache/abc123", false},
		{"~/.kube/kubens/colima", false},
		{"~/.kube/kubectx", false},
	} {
		reason := pre(t, "Read", map[string]any{"file_path": c.path})
		switch {
		case c.block && reason == "":
			t.Errorf("Read %s must be blocked, it is a kubeconfig", c.path)
		case !c.block && reason != "":
			t.Errorf("Read %s must be allowed, it holds no credential: %q", c.path, reason)
		}
	}
}

// A .pem file is a container. A CA certificate holds only public data.
// If the hook can read the file, the content decides. If not, the name decides.
// A PRIVATE KEY block in the file always causes a block.
func TestPublicCertificatesAreNotCredentials(t *testing.T) {
	dir := t.TempDir()
	cert := "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----\n"
	der, err := x509.MarshalPKCS8PrivateKey(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, c := range []struct {
		tool, field, value string
		block              bool
	}{
		// the live false positive: an unreadable path, so the name decides
		{"Bash", "command", `wc -l "/Library/Application Support/Cloudflare/installed_cert.pem"`, false},
		{"Bash", "command", `cat /etc/ssl/cert.pem "/Library/Application Support/Cloudflare/installed_cert.pem" > bundle.pem`, false},
		{"Read", "file_path", "/Library/Application Support/Cloudflare/installed_cert.pem", false},
		// content decides when the file is readable, whatever its name
		{"Read", "file_path", write("server.pem", cert), false},
		{"Read", "file_path", write("chain.pem", cert+cert), false},
		{"Read", "file_path", write("key.pem", key), true},
		{"Read", "file_path", write("cert.pem", cert+key), true}, // cert name, key inside
		{"Bash", "command", "cat " + write("tls.pem", key), true},
		// unreadable and not named as a certificate: still blocked
		{"Read", "file_path", "/nonexistent/privkey.pem", true},
		{"Read", "file_path", "/nonexistent/client.pem", true},
		{"Read", "file_path", "/nonexistent/cert-key.pem", true},
	} {
		reason := pre(t, c.tool, map[string]any{c.field: c.value})
		switch {
		case c.block && reason == "":
			t.Errorf("%s %q holds a private key and must be blocked", c.tool, c.value)
		case !c.block && reason != "":
			t.Errorf("%s %q holds only certificates, got %q", c.tool, c.value, reason)
		}
	}
}

// The first argument to jq is a filter, not a path. The filter .env.X selects
// a key. It does not name an .env file. The file arguments after the filter
// are still paths. With -f, jq reads the filter from a file.
func TestJqFilterIsNotAPath(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		block bool
	}{
		{"jq -r .env.CTXGUARD_ALLOW settings.json", false},
		{"jq '.env.CTXGUARD_ALLOW' ~/.claude/settings.json", false},
		{`cat settings.json | jq -r ".env.FOO // empty"`, false},
		{"jq . .env", true},
		{"jq -r .env.FOO .env", true},
		{"jq -f .env settings.json", true},
	} {
		reason := pre(t, "Bash", map[string]any{"command": c.cmd})
		switch {
		case c.block && reason == "":
			t.Errorf("Bash %q reads a credential and must be blocked", c.cmd)
		case !c.block && reason != "":
			t.Errorf("Bash %q only names a jq key, got %q", c.cmd, reason)
		}
	}
}

// A name in text is not a read. These are text: a commit message, a grep
// pattern, a prompt to another program, a heredoc body that goes to cat or git.
// The hook checks a heredoc body that goes to an interpreter, because it is code.
// It also checks a $(...) in a message, because the shell runs it.
func TestMentionIsNotARead(t *testing.T) {
	for _, c := range []struct {
		cmd   string
		block bool
	}{
		{`git commit -m "keep credentials out of logs"`, false},
		{`git commit -am 'stop reading ~/.pgpass and .env.local'`, false},
		{"git commit -m \"$(cat <<'EOF'\nhook: never read ~/.pgpass or .env.local\n\ncredentials stay out\nEOF\n)\"", false},
		{"cat <<'EOF' > notes.md\nnever cat ~/.pgpass\nEOF", false},
		{`gh pr create --title "ignore .env.local" --body "credentials are safe"`, false},
		{"grep -rn credentials internal/", false},
		{`rg -n '\.env\.' src`, false},
		{`claude -p "explain why ~/.pgpass is blocked"`, false},
		// text that runs, or a real read beside the text
		{`git commit -m "$(cat .env)"`, true},
		{`git commit -m "ok" && cat ~/.pgpass`, true},
		{"python3 - <<'EOF'\nprint(open('.env').read())\nEOF", true},
		{"cat <<'EOF' | sh\ncat ~/.pgpass\nEOF", true},
		{`bash -c "cat .env"`, true},
		{"grep KEY .env", true},
		{"grep -f .env app.log", true},
		{"cat credentials", true},
	} {
		reason := pre(t, "Bash", map[string]any{"command": c.cmd})
		switch {
		case c.block && reason == "":
			t.Errorf("Bash %q reads a credential and must be blocked", c.cmd)
		case !c.block && reason != "":
			t.Errorf("Bash %q only mentions one, got %q", c.cmd, reason)
		}
	}
}

// CTXGUARD_ALLOW comes from the hook environment only. Do not let the command
// line set it, or the model can exempt itself.
func TestAllowListIsNotSetFromTheCommand(t *testing.T) {
	for _, cmd := range []string{
		"CTXGUARD_ALLOW=.env cat .env",
		"export CTXGUARD_ALLOW=.pgpass; cat ~/.pgpass",
	} {
		if pre(t, "Bash", map[string]any{"command": cmd}) == "" {
			t.Errorf("Bash %q must be blocked", cmd)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestAllowListExempts(t *testing.T) {
	if pre(t, "Read", map[string]any{"file_path": "tests/fixtures/.env"}) == "" {
		t.Fatal("a fixture .env is blocked by default")
	}
	t.Setenv("CTXGUARD_ALLOW", "tests/fixtures/")
	if reason := pre(t, "Read", map[string]any{"file_path": "tests/fixtures/.env"}); reason != "" {
		t.Errorf("CTXGUARD_ALLOW must exempt the path, got %q", reason)
	}
}

func TestRefusalNamesTheAlternative(t *testing.T) {
	msg := RefusalMessage(pre(t, "Read", map[string]any{"file_path": ".env"}))
	if !strings.Contains(msg, "op read") {
		t.Errorf("a block must point somewhere, or the model retries another way: %q", msg)
	}
}

func TestEventInference(t *testing.T) {
	if got := (Payload{ToolResponse: json.RawMessage(`{}`)}).Event(); got != "PostToolUse" {
		t.Errorf("a payload with a tool_response is PostToolUse, got %s", got)
	}
	if got := (Payload{ToolName: "Read"}).Event(); got != "PreToolUse" {
		t.Errorf("a payload without one is PreToolUse, got %s", got)
	}
	if got := (Payload{HookEventName: "PostToolUse"}).Event(); got != "PostToolUse" {
		t.Errorf("hook_event_name is authoritative, got %s", got)
	}
}

// ---- redaction ----------------------------------------------------------

// stub reports exactly the findings it is given. Real gitleaks decides what
// counts as a secret; that is its job and testing it here would only pin down
// its rule set. This pins down ours - ordering, replacement, failure paths.
type stub []string

func (s stub) Secrets(string) []string { return []string(s) }

func redact(t *testing.T, response string, scanner Scanner) Redaction {
	t.Helper()
	return PostToolUse(json.RawMessage(response), scanner)
}

func TestRedactsAndPreservesTheRest(t *testing.T) {
	r := redact(t, `{"stdout":"connecting...\nTOKEN=s3cr3t\ndone\n","stderr":""}`, stub{"s3cr3t"})
	out := string(r.Updated)
	if strings.Contains(out, "s3cr3t") {
		t.Fatalf("the secret must be gone: %s", out)
	}
	if !strings.Contains(out, "connecting") || !strings.Contains(out, "done") {
		t.Errorf("surrounding output must survive: %s", out)
	}
	if !strings.Contains(out, "[redacted:") || r.Count != 1 {
		t.Errorf("expected one hash token, got %s (count=%d)", out, r.Count)
	}
}

func TestRedactsEveryOccurrenceAndNestedFields(t *testing.T) {
	r := redact(t, `{"stdout":"A B A","file":{"content":"A"}}`, stub{"A"})
	if strings.Count(string(r.Updated), "[redacted:") != 3 {
		t.Errorf("every occurrence, nested included: %s", r.Updated)
	}
}

// REGRESSION: findings overlap - a bare key is often reported alongside the
// longer string containing it. Replacing the short one first leaves a mangled
// fragment of the long one, with part of the secret still visible.
func TestLongestFindingIsReplacedFirst(t *testing.T) {
	inner, outer := "abc123SECRET", "user:abc123SECRET@host"
	r := redact(t, `{"stdout":"url=postgres://`+outer+`/db"}`, stub{inner, outer})
	if strings.Contains(string(r.Updated), "abc123") {
		t.Errorf("no fragment may survive: %s", r.Updated)
	}
}

func TestStableHashAndSalt(t *testing.T) {
	a := string(redact(t, `{"stdout":"X"}`, stub{"X"}).Updated)
	b := string(redact(t, `{"stdout":"p X s"}`, stub{"X"}).Updated)
	if !strings.Contains(b, strings.TrimSuffix(strings.TrimPrefix(a, `{"stdout":"`), `"}`)) {
		t.Errorf("the same secret must hash the same: %s vs %s", a, b)
	}
	if c := string(redact(t, `{"stdout":"Y"}`, stub{"Y"}).Updated); c == a {
		t.Error("different secrets must not share a token")
	}
	t.Setenv("CTXGUARD_SALT", "machine-42")
	if salted := string(redact(t, `{"stdout":"X"}`, stub{"X"}).Updated); salted == a {
		t.Error("CTXGUARD_SALT must change the token")
	}
}

func TestCleanOutputIsUntouched(t *testing.T) {
	if r := redact(t, `{"stdout":"all tests passed"}`, stub{}); r.Updated != nil {
		t.Errorf("clean output must pass through, got %s", r.Updated)
	}
}

func TestDisableOptsOut(t *testing.T) {
	t.Setenv("CTXGUARD_DISABLE_REDACT", "1")
	if r := redact(t, `{"stdout":"X"}`, stub{"X"}); r.Updated != nil || r.Count != 0 {
		t.Error("CTXGUARD_DISABLE_REDACT=1 must pass output through")
	}
}

// REGRESSION: redacting must never hand back corrupt JSON. A finding that
// straddles the serialization's own quoting would do exactly that (a lone
// quote is the degenerate version), so the hook keeps the original and warns.
func TestCorruptingReplacementIsRefused(t *testing.T) {
	r := redact(t, `{"stdout":"value","note":"x"}`, stub{`"`})
	if r.Updated != nil {
		t.Fatalf("a corrupting replacement must not be emitted: %s", r.Updated)
	}
	if !r.Failed || !strings.Contains(r.FailureMessage(), "sensitive") {
		t.Error("...but the leak must still be announced")
	}
}

func TestOutputContract(t *testing.T) {
	out, err := redact(t, `{"stdout":"X"}`, stub{"X"}).Output()
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		HookSpecificOutput struct {
			HookEventName     string          `json:"hookEventName"`
			UpdatedToolOutput json.RawMessage `json:"updatedToolOutput"`
		} `json:"hookSpecificOutput"`
		SystemMessage string `json:"systemMessage"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatal(err)
	}
	if body.HookSpecificOutput.HookEventName != "PostToolUse" {
		t.Errorf("wrong event name: %s", body.HookSpecificOutput.HookEventName)
	}
	if len(body.HookSpecificOutput.UpdatedToolOutput) == 0 || body.SystemMessage == "" {
		t.Errorf("output must carry the result and tell the user: %s", out)
	}
}

// The real scanner, exercised once: synthesised secrets, never real ones -
// gitleaks allowlists the vendors' own documentation samples, so a hardcoded
// "example" key would test nothing.
func TestGitleaksFindsAndIgnores(t *testing.T) {
	g, err := NewGitleaks()
	if err != nil {
		t.Skipf("gitleaks unavailable: %v", err)
	}
	slack := "xoxb-123456789012-123456789012-" + strings.Repeat("aB3x", 6)
	if got := g.Secrets("SLACK_TOKEN=" + slack); len(got) == 0 {
		t.Errorf("a slack bot token should be detected")
	}
	if got := g.Secrets("the quick brown fox jumps over the lazy dog"); len(got) != 0 {
		t.Errorf("prose must not be flagged: %v", got)
	}
}

// GitLab tokens go through the whole path - real scanner, real rewrite - and
// none of them may survive into the result. Routable PATs are the default
// format since GitLab 17; the dot-suffixed tail is the part a short-match
// replacement would leave behind.
func TestGitlabTokensAreRedacted(t *testing.T) {
	g, err := NewGitleaks()
	if err != nil {
		t.Skipf("gitleaks unavailable: %v", err)
	}
	body := "Zq8vR2mK7pL4xN9wT3bY6cH1"
	tokens := map[string]string{
		"pat":      "glpat-" + body[:20],
		"routable": "glpat-" + body + "Fj5d.01" + "k3m9p2q",
		"runner":   "glrt-" + body[:20],
		"deploy":   "gldt-" + body[:20],
		"job":      "glcbt-64_" + body[:20],
		"feed":     "glft-" + body[:20],
		"session":  "_gitlab_session=" + strings.ToLower(body[:16]+body[:16]),
	}
	for name, tok := range tokens {
		resp, _ := json.Marshal(map[string]string{"stdout": "remote: token " + tok + "\n"})
		r := PostToolUse(resp, g)
		if r.Count == 0 || r.Updated == nil {
			t.Errorf("%s: %q was not detected", name, tok)
			continue
		}
		if strings.Contains(string(r.Updated), tok) || strings.Contains(string(r.Updated), body[:20]) {
			t.Errorf("%s: secret survived redaction: %s", name, r.Updated)
		}
	}
}
