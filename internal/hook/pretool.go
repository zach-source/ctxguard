package hook

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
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
	// .kube/ files are matched by location instead - see kubeCredential
	`|([\w.-]+\.)?kubeconfig` +
	`|secrets?\.(ya?ml|json|toml|env)` +
	`|\.git-credentials|\.vault-token|\.envrc|application_default_credentials\.json` +
	// ordinary names that hold a credential only in this directory
	`|\.docker/config\.json|gh/hosts\.yml|sops/age/keys\.txt|proc/[^/]+/environ` +
	// Terraform state keeps provider secrets in plain text. A .tfvars file
	// typically holds none, so it is not here.
	`|[\w.*-]+\.tfstate(\.backup)?` +
	`)$`)

// kubeDir locates a .kube directory anywhere in a path.
var kubeDir = regexp.MustCompile(`(^|/)\.kube/`)

// kubeNotCredential are the entries under .kube that hold no credential: the
// API discovery caches, and the context names kubectx/kubens remember.
var kubeNotCredential = map[string]bool{
	"cache": true, "http-cache": true, "kubectx": true, "kubens": true,
}

// kubeCredential reports whether path is inside a .kube directory, which by
// convention makes it a kubeconfig. Matching on location rather than on name
// is what catches a multi-cluster layout: one file per cluster, named for the
// cluster and often with no extension at all (.kube/prod, .kube/k0s-staging.yaml,
// .kube/zcloud-edge-01). Every one of those is a full credential and no naming
// rule finds them.
func kubeCredential(path string) bool {
	loc := kubeDir.FindStringIndex(path)
	if loc == nil {
		return false
	}
	top, _, _ := strings.Cut(path[loc[1]:], "/")
	return top != "" && !kubeNotCredential[top]
}

// .env.example and friends are templates - blocking them is pure friction.
var templateSuffix = regexp.MustCompile(`(?i)\.(example|sample|template|dist|tmpl)$`)

// globMeta are the characters that make a shell word a glob.
const globMeta = "*?[]"

// globSamples are credential names that a glob can expand to.
var globSamples = []string{
	".env", ".env.local", ".envrc", ".netrc", ".npmrc", ".pgpass", ".pypirc",
	".git-credentials", ".vault-token", "credentials", "credentials.json",
	"id_rsa", "id_ed25519", "kubeconfig", "secrets.yaml", "secrets.json",
}

// credentialDirs are directories where even a bare "*" finds a credential.
var credentialDirs = map[string]bool{".ssh": true, ".aws": true}

// globReaches reports whether the last part of path is a glob that can expand
// to a credential name.
//
// ponytail: outside credentialDirs the glob must start with two literal
// characters. `cat *` can print a credential, but `wc -l *` is too common to
// block. PostToolUse still redacts what comes back.
func globReaches(path string) bool {
	dir, base := filepath.Split(path)
	literal := strings.IndexAny(base, globMeta)
	if literal < 0 || (literal < 2 && !credentialDirs[filepath.Base(dir)]) {
		return false
	}
	for _, name := range globSamples {
		if ok, _ := filepath.Match(base, name); ok {
			return true
		}
	}
	return false
}

// verbStart matches the text before a verb: the start of a command, then any
// wrapper or keyword, then the directory of the program. A "(" after a letter
// is a function call in other code, not a subshell.
const verbStart = "(?:^|[;&|\n`]|(?:^|[\\s$<;&|\"])\\(|\\{\\s)\\s*" +
	`(?:(?:sudo|doas|command|exec|nohup|time|then|do|else)\s+(?:-\S+\s+)*)*(?:/\S*/)?`

// verbEnd matches the end of a command that has no more arguments.
const verbEnd = "\\s*(?:$|[;&|)\n`]|\\d?>)"

// Shell that dumps the environment wholesale. Bare `env`/`printenv` only -
// `env FOO=1 cmd` sets a variable and prints nothing.
var commandPatterns = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(verbStart + `(env|printenv)(\s+(-0|--null))?` + verbEnd), "dumps the whole environment"},
	{regexp.MustCompile(verbStart + `export\s+-p\b`), "dumps exported variables"},
	{regexp.MustCompile(verbStart + `(export|set|(declare|typeset)(\s+-[px]+)?)` + verbEnd), "dumps the shell variables"},
	{regexp.MustCompile(`\bsecurity\s+find-(generic|internet)-password\b.*\s-w\b`), "prints a keychain secret"},
	{regexp.MustCompile(`\bhistory\b\s*($|[;&|>])`), "shell history often contains pasted secrets"},
	// `kubectl config view` alone redacts the credentials; --raw is the flag
	// that prints them. Nothing else in the command names a file, so this is
	// the only place the read can be seen.
	{regexp.MustCompile(`\b(kubectl|kubecolor|oc)\b[^;&|]*\bconfig\s+view\b[^;&|]*--raw\b`), "prints the kube config credentials in full"},
}

// Tools whose result is file content the model then sees.
var readTools = map[string]bool{
	"Read": true, "Edit": true, "MultiEdit": true, "NotebookRead": true,
	"NotebookEdit": true, "Grep": true, "Glob": true,
}

// commandToken splits a shell command into path-ish tokens. '=' ':' and the
// braces are in the set so an assignment (KUBECONFIG=a:b) and a braced
// reference (${KUBECONFIG}) each stay one token: split apart, the variable
// NAME reads as a file name and setting a variable looks like reading a file.
// The glob characters are in the set so `~/.ssh/*` stays one token too.
var commandToken = regexp.MustCompile(`[\w./~$@{}=:*?\[\]-]+`)

// plumbing tokens bind a path to a tool that consumes it rather than naming
// something to read: a VAR=path assignment, or --kubeconfig=path. Any variable
// name is accepted because an assignment prints nothing whatever it is called;
// the token that later consumes it is judged on its own.
//
// ponytail: that leaves `V=~/.kube/prod cat $V` open, since secretPath knows
// nothing about V. Closing it means blocking on "a dump verb appears anywhere
// in a command that also binds a secret path", which fails on the far more
// common `KUBECONFIG=~/.kube/prod kubectl get pods | head`. The hole is the
// cheaper mistake, and PostToolUse still redacts what comes back.
var plumbing = regexp.MustCompile(`^(\w+|--(kubeconfig|config))=`)

// ...and these flags do the same to the token after them.
var plumbingFlags = map[string]bool{"--kubeconfig": true, "--config": true}

// contextFlags name a kube context: a key inside the kubeconfig, not a file.
// Teams often name a context for its file (prod.kubeconfig). Without this,
// the hook sees `kubectl --context prod.kubeconfig get pods` as a read.
var contextFlags = map[string]bool{"--context": true, "--kube-context": true}

// kubeTools are the verbs whose context flag takes a context name. Other
// verbs keep the normal check: `diff --context a b` prints both files.
//
// ponytail: a wrapper verb (sudo, watch) hides the kube tool, so its context
// value gets the normal check. Add verbs here if one shows up in practice.
var kubeTools = map[string]bool{
	"kubectl": true, "kubecolor": true, "oc": true, "helm": true,
	"helmfile": true, "k9s": true, "stern": true, "flux": true, "argocd": true,
}

// contextGap is the text that can come between a context flag and its value:
// "=" or blanks, then one optional opening quote. An operator, a redirection,
// a substitution or a newline does not match, so the next token is not the
// value of the flag.
var contextGap = regexp.MustCompile(`^(=|[ \t]+)(["']?)$`)

// bareName reports whether value can be a context name. A value with "/",
// "~" or "$" is a path or a variable, so the hook still judges it.
func bareName(value string) bool {
	return value != "" && !strings.ContainsAny(value, "/~$")
}

// contextName reports whether the token at cur is the value of a kube context
// flag. prev is the location of the token before it, or nil. Two forms match:
// --context=name as one token, and --context name, --context "name" or
// --context="name" as two tokens.
func contextName(scan string, prev, cur []int) bool {
	token := scan[cur[0]:cur[1]]
	if flag, value, ok := strings.Cut(token, "="); ok && contextFlags[flag] {
		return kubeTools[verbBefore(scan[:cur[0]])] && bareName(value)
	}
	if prev == nil {
		return false
	}
	flag, gap := scan[prev[0]:prev[1]], scan[prev[1]:cur[0]]
	if f, ok := strings.CutSuffix(flag, "="); ok {
		flag, gap = f, "="+gap
	}
	m := contextGap.FindStringSubmatch(gap)
	if m == nil || !contextFlags[flag] || !kubeTools[verbBefore(scan[:prev[0]])] || !bareName(token) {
		return false
	}
	// An opening quote needs its closing quote right after the value.
	return strings.HasPrefix(scan[cur[1]:], m[2])
}

// shellVar matches a variable in every form a command names one: $KUBECONFIG,
// ${KUBECONFIG}, or bare as in `unset KUBECONFIG`. A variable name is not the
// file it points at.
var shellVar = regexp.MustCompile(`^\$?\{?([A-Z][A-Z0-9_]*)\}?$`)

// dumpVerbs copy a whole file into the transcript. A literal path blocks
// whatever the verb - an unrecognised verb has to fail closed - so this list
// only has to settle $VAR references, where the verb is the only thing that
// separates `cat $KUBECONFIG` from `kubectl --kubeconfig $KUBECONFIG get pods`.
// Pattern-takers (grep, sed, awk) are deliberately absent: `grep -r KUBECONFIG .`
// searches a repo for the name and prints no credential.
//
// ponytail: whole-file readers only. A $VAR read through a verb that is not
// here gets past; widen the list if one shows up in practice.
var dumpVerbs = regexp.MustCompile(
	`(^|[;&|(]\s*|\s)(cat|bat|less|more|head|tail|nl|tac|strings|xxd|od|hexdump|base64|cp)\s`)

// quoted is a single-quoted string, or a double-quoted one with no "$",
// backquote or backslash. The shell expands nothing in it, so it is text.
const quoted = `'[^']*'|"[^"$` + "`" + `\\]*"`

// patternArg finds the first argument after the flags of jq or grep: a filter
// or a search pattern. `jq .env.FOO settings.json` selects a key, and
// `grep -r credentials .` searches for a word. Neither reads the file it names.
// The hook checks the arguments after the pattern as paths.
var patternArg = regexp.MustCompile(`(^|[\s;&|(])(jq|yq|gojq|grep|egrep|fgrep|rg|ag)` +
	`((?:\s+-[\w-]+(?:=\S*)?)*)\s+` +
	`(` + quoted + `|[^-\s'"|;&()][^\s'"|;&()]*)`)

// patternFromFile flags make the verb read its pattern from a file, or search
// the files a glob names. Then the argument is a path.
var patternFromFile = regexp.MustCompile(`\s(-\w*f|--from-file|--file|-g|--glob|--iglob|--pre)(\s|=|$)`)

// messageArg finds a message or a prompt: git commit -m, gh --title and
// --body, claude -p. Only a quoted value is text.
var messageArg = regexp.MustCompile(`(\bgit\s[^;&|\n]*?\s-a?m|--message|--body|--title|--notes|--prompt` +
	`|\bclaude(?:\s[^;&|\n]*?)?\s(?:-p|--print))(=|\s+)(` + quoted + `)`)

// messageArg finds only the first message of a git command. gitCommand and
// gitMessage find the others.
var (
	gitCommand = regexp.MustCompile(`\bgit\s(?:[^;&|\n'"]|` + quoted + `)*`)
	gitMessage = regexp.MustCompile(`(\s-a?m)(=|\s+)(` + quoted + `)`)
)

// heredoc finds the start of a heredoc and its delimiter.
var heredoc = regexp.MustCompile(`<<-?\s*['"]?(\w+)['"]?`)

// textSinks use a heredoc body as text: cat and tee copy it, git and gh use
// it as a message.
var textSinks = map[string]bool{"cat": true, "tee": true, "git": true, "gh": true, "glab": true, "bd": true}

// runsCode finds a verb that can run text as code, such as a script that a
// heredoc wrote.
var runsCode = regexp.MustCompile(`(^|[;&|(\n]\s*)(sh|bash|zsh|dash|python[\d.]*|node|ruby|perl|source|eval|xargs|\.)(\s|$)`)

// withoutText replaces each argument that is text, not a path, with an empty
// quoted string. The hook then judges the remaining tokens as before.
func withoutText(command string) string {
	command = withoutHeredocs(command)
	command = blankArgs(command, messageArg, nil)
	command = gitCommand.ReplaceAllStringFunc(command, func(git string) string {
		return blankArgs(git, gitMessage, nil)
	})
	return blankArgs(command, patternArg, patternFromFile.MatchString)
}

// withoutHeredocs removes each heredoc body that goes to a text sink. A pipe
// after the heredoc marker keeps the body. If the rest of the command can run
// code, the hook keeps all bodies.
//
// ponytail: one heredoc for each line. A second marker on the same line is
// not found, so the hook checks that body.
func withoutHeredocs(command string) string {
	lines := strings.Split(command, "\n")
	delim := ""
	for i, line := range lines {
		if delim != "" {
			if strings.TrimSpace(line) == delim {
				delim = ""
			} else {
				lines[i] = ""
			}
			continue
		}
		m := heredoc.FindStringSubmatchIndex(line)
		if m != nil && !strings.Contains(line[m[1]:], "|") && textSinks[verbBefore(line[:m[0]])] {
			delim = line[m[2]:m[3]]
		}
	}
	out := strings.Join(lines, "\n")
	if runsCode.MatchString(out) {
		return command
	}
	return out
}

// lastCommand returns the text of the last command in s.
func lastCommand(s string) string {
	s = strings.ReplaceAll(s, "\\\n", " ") // a continued line is one command
	return s[strings.LastIndexAny(s, ";&|(`\n")+1:]
}

// verbBefore returns the verb of the last command in s, after any VAR=value.
func verbBefore(s string) string {
	for _, f := range strings.Fields(lastCommand(s)) {
		if !plumbing.MatchString(f) {
			return filepath.Base(f)
		}
	}
	return ""
}

// nameOnly finds a command that uses the name of a file and prints none of its
// content. A keyword such as "if" can come before it.
var nameOnly = regexp.MustCompile(`^\s*(?:(?:if|elif|while|until|then|do|else|!)\s+)*` +
	`(?:ls|rm|stat|test|\[|\[\[|chmod|chown|touch|echo|printf|find|git\s+(?:check-ignore|ls-files|rm))\s`)

// passesNames finds text that gives a file name to another command: find -exec,
// or the last argument of the command before.
var passesNames = regexp.MustCompile(`\s-(exec|ok)|\$_|!\$`)

// pipe is a single "|", not "||".
var pipe = regexp.MustCompile(`(^|[^|])\|([^|]|$)`)

// printsNoContent reports whether the token at loc is an argument of a nameOnly
// command. The answer is false if the shell can give the name to a command that
// opens the file: in a substitution, before a pipe, or when the line runs code.
//
// ponytail: this is not a shell parser. Each doubtful form keeps the block, so
// `(cd app && ls .env)` and `ls .env | wc -l` stay blocked.
func printsNoContent(scan string, loc []int) bool {
	before := scan[:loc[0]]
	command := lastCommand(before)
	// An odd quote means that the separator was inside a string. A quote at
	// the end only opens the token.
	quotes := strings.TrimRight(command, `'"`)
	return nameOnly.MatchString(command) &&
		strings.Count(quotes, "'")%2 == 0 && strings.Count(quotes, `"`)%2 == 0 &&
		!strings.ContainsAny(before, "()`") &&
		!pipe.MatchString(scan[loc[1]:]) &&
		!passesNames.MatchString(scan) && !runsCode.MatchString(scan)
}

// blankArgs replaces the last group of each match of re with an empty quoted
// string. If keep returns true for the text before that group, the match stays.
func blankArgs(command string, re *regexp.Regexp, keep func(string) bool) string {
	var b strings.Builder
	last := 0
	for _, m := range re.FindAllStringSubmatchIndex(command, -1) {
		v := len(m) - 2 // the last group is the argument
		if keep != nil && keep(command[m[0]:m[v]]) {
			continue
		}
		b.WriteString(command[last:m[v]])
		b.WriteString("''")
		last = m[v+1]
	}
	return b.String() + command[last:]
}

// reads reports whether token names a credential whose CONTENTS the command
// will copy into the transcript, as opposed to one whose PATH it merely hands
// to a tool. previous is the token before it, which is what makes a bare
// `--kubeconfig <path>` legible.
func reads(command, token, previous string) bool {
	if plumbing.MatchString(token) || plumbingFlags[previous] {
		return false // bound to a consumer; whatever consumes it is judged separately
	}
	if v := shellVar.FindStringSubmatch(token); v != nil {
		return dumpVerbs.MatchString(command) && secretPath(v[1])
	}
	// A colon separates paths in a mount or a KUBECONFIG list, so the parts
	// are what name a file, not the token.
	for _, part := range strings.Split(token, ":") {
		if secretPath(part) {
			return true
		}
	}
	// `*.env` and `$KUBECONFIG*` name a credential in the text around the glob.
	if strings.ContainsAny(token, globMeta) && !allowed(token) {
		for _, piece := range strings.FieldsFunc(token, func(r rune) bool { return strings.ContainsRune(globMeta, r) }) {
			if reads(command, piece, "") {
				return true
			}
		}
	}
	return false
}

// secretPath reports whether path names a credential file, directly or through
// a symlink.
func secretPath(path string) bool {
	if path == "" {
		return false
	}
	// testdata/../.env is not in testdata/.
	if allowed(path) && (!strings.Contains(path, "..") || allowed(filepath.Clean(path))) {
		return false
	}
	if namesSecret(path) {
		return true
	}
	target, err := filepath.EvalSymlinks(expandHome(path))
	return err == nil && !allowed(target) && namesSecret(target)
}

// namesSecret judges path by its name, and a .pem file also by its content.
func namesSecret(path string) bool {
	path = strings.TrimRight(path, "/")
	if templateSuffix.MatchString(path) {
		return false
	}
	name := strings.ReplaceAll(path, "~", "") // .env~ is a backup of .env
	return (secretPaths.MatchString(name) && !publicCert(expandHome(path))) ||
		kubeCredential(path) || globReaches(path)
}

// expandHome replaces a home directory prefix as the shell does.
//
// ponytail: other variables, and a `cd` earlier in the command, are not
// followed. For such a path only the name decides.
func expandHome(path string) string {
	for _, prefix := range []string{"~/", "$HOME/", "${HOME}/"} {
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			return filepath.Join(os.Getenv("HOME"), rest)
		}
	}
	return path
}

// certName and keyName judge a .pem file by its base name when the hook
// cannot read it: installed_cert.pem, fullchain.pem, ca-bundle.pem against
// privkey.pem and cert-key.pem.
var (
	certName = regexp.MustCompile(`(?i)(cert|crt|chain|bundle|(^|[-_.])ca[-_.])`)
	keyName  = regexp.MustCompile(`(?i)(key|priv|secret)`)
)

// publicCert reports whether path is a .pem file that holds only
// certificates. A certificate is public data, so it is not a credential. If
// the hook can read the file, the content decides: it must have a
// CERTIFICATE block and no PRIVATE KEY block. If not, the name decides.
//
// ponytail: a Bash token is cut at a space, so a path with a space in it is
// never readable here and only the name decides.
func publicCert(path string) bool {
	if !strings.EqualFold(filepath.Ext(path), ".pem") {
		return false
	}
	// Only a regular file: a read of a FIFO does not return.
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
		if body, err := os.ReadFile(path); err == nil {
			return bytes.Contains(body, []byte("-----BEGIN CERTIFICATE-----")) &&
				!bytes.Contains(body, []byte("PRIVATE KEY"))
		}
	}
	name := filepath.Base(path)
	return certName.MatchString(name) && !keyName.MatchString(name)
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
		scan := withoutText(command)
		var prev []int
		for _, loc := range commandToken.FindAllStringIndex(scan, -1) {
			token, previous := scan[loc[0]:loc[1]], ""
			if prev != nil {
				previous = scan[prev[0]:prev[1]]
			}
			if !contextName(scan, prev, loc) && !printsNoContent(scan, loc) && reads(scan, token, previous) {
				return fmt.Sprintf("the command reads %s, which holds credentials", token)
			}
			prev = loc
		}
		for _, p := range commandPatterns {
			for _, match := range p.re.FindAllString(scan, -1) {
				if !allowed(match) {
					return "the command " + p.why
				}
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
