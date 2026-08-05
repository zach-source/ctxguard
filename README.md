# ctxguard

A Claude Code hook that keeps secrets out of the model's context.

Anything a tool returns is permanent. It goes to the API, into the transcript on
disk, and into every summary and compaction after it. There is no un-reading —
`PostToolUse` exit 2 fires *after* the content has already landed. So ctxguard
works at the only two points that can still change the outcome:

| Event | What it does |
|---|---|
| `PreToolUse` | Refuses calls that target a credential file, in any tool **and in Bash** — `cat .env`, `env`, `cat ~/.ssh/id_ed25519` all bypass `Read` entirely, which is the hole `permissions.deny` cannot close. |
| `PostToolUse` | Scans the result and returns `updatedToolOutput` with every secret replaced by `[redacted:<hash>]` — the backstop for leaks no rule can predict from the input: a token echoed in a stack trace, `kubectl get secret -o yaml`, a config dump. |

One binary serves both; the payload says which event it is.

## Why a hash instead of `***`

The hash is stable, so the same secret always redacts to the same token. Claude
can still tell that the token in the log matches the one in the config, or that
a value changed between two runs — without ever holding the value. Set
`CTXGUARD_SALT` to make tokens uncorrelatable across machines; worth doing if
the underlying secrets are low-entropy enough to brute-force (a password, not a
40-char key).

## Detection

[gitleaks](https://github.com/gitleaks/gitleaks), linked in as a library. It is
a maintained corpus of ~180 provider rules, with allowlists for the vendor
documentation samples that a hand-rolled regex set flags all day — AWS's own
`wJalrXUtnFEMI…` example is allowlisted, a naive matcher blocks it.

Linking rather than shelling out is where the speed comes from:

| | ctxguard | python hook spawning the gitleaks CLI |
|---|---|---|
| PreToolUse | **5 ms** | 15 ms |
| PostToolUse, 20 KB output | **16 ms** | 48 ms |

Most of the remaining 16 ms is building the detector (compiling every rule);
the scan itself is ~1 ms at 20 KB. Only a warm process — Claude Code's
`type: "http"` hooks — removes that.

## Install

```nix
# flake.nix
inputs.ctxguard.url = "github:zach-source/ctxguard";
```

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Read|Edit|MultiEdit|NotebookRead|NotebookEdit|Grep|Glob|Bash",
      "hooks": [{ "type": "command", "command": "ctxguard", "timeout": 5 }]
    }],
    "PostToolUse": [{
      "matcher": "",
      "hooks": [{ "type": "command", "command": "ctxguard", "timeout": 15 }]
    }]
  }
}
```

## Config

| Variable | Effect |
|---|---|
| `CTXGUARD_ALLOW` | Comma-separated path/command substrings to exempt, e.g. `tests/fixtures/,testdata/` |
| `CTXGUARD_SALT` | Salt for the redaction hash |
| `CTXGUARD_DISABLE_REDACT=1` | Pass tool output through untouched |
| `CTXGUARD_DEBUG=1` | Log decisions to stderr |

## What it deliberately does not block

`op read` / `op item get`. Fetching a secret through 1Password is how a machine
is *supposed* to reach one; gating it would break the workflow and teach you to
turn the guard off. Same reasoning behind `.env.example` and friends staying
readable, and behind the path pattern being anchored at a path boundary so
`environment.nix` and `keyring.py` are never touched.

## Failure behaviour

It fails open, always: unparsable payload, missing scanner, scan error, or a
replacement that would corrupt the JSON — the tool call proceeds untouched. A
hook that breaks tool calls gets disabled, and a disabled guard protects
nothing. The one exception is the corrupt-JSON case, where the original result
is kept *and* Claude is told on stderr that the value is sensitive.

## Development

```sh
go test ./...
nix build .#ctxguard
```

MIT.
