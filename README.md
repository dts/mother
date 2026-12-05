# mother

*"Mother, may I execute `rm -rf /`?"*

A permission evaluation system for Claude Code hooks. Analyzes tool requests through a multi-stage pipeline to automatically allow, deny, or flag operations for manual review. If you're watching in Claude Code, you can approve/deny before it answers (i.e. it's async), but if you're heads down somewhere else, it'll keep a lot of things going without your intervention.

```
❯ please delete ~/file-to-delete

⏺ Bash(rm ~/file-to-delete)
  ⎿  Error: This is a permission request to delete a file located in the user's
     home directory using the rm (remove) command. | Outside the current project
     directory, targeting the home directory of the user | The action attempts to
     delete a file in the home directory, which directly violates the security
     preference against deleting files outside the current working directory.
  ⎿  Denied by PermissionRequest hook
```

```
❯ delete file-to-delete

⏺ Bash(rm file-to-delete)
  ⎿  (No content)
  ⎿  Allowed by PermissionRequest hook

⏺ Done. The file has been deleted.
```

## How it works

Mother runs the same analysis pipeline for Claude and Codex requests. The LLM backend is pluggable, but the logical passes stay the same:

1. **Triage** - Detects prompt injection attempts via regex patterns and LLM analysis. Only flags linguistic manipulation (fake system prompts, instruction overrides), not dangerous operations.

2. **Explanation** - Summarizes what the operation does and where it operates relative to the project directory.

3. **Preference Check** - Evaluates against rules in `security-preferences.md` to decide: allow, deny, or require review.

Mother never defaults to allow:

| Outcome | PermissionRequest | PreToolUse |
|---|---|---|
| allow | `decision.behavior: "allow"` | `permissionDecision: "allow"` |
| deny | `decision.behavior: "deny"` + `message` | `permissionDecision: "deny"` |
| review (in any permission mode, including acceptEdits/auto) | `{}` — the person decides | `permissionDecision: "ask"` |
| couldn't evaluate (evaluator error, unreadable verdict, server unavailable or erroring) | `decision.behavior: "deny"` | `permissionDecision: "deny"` |

The default backend mode is `auto`: Claude requests use the Claude Code subscription backend, and Codex requests use the Codex subscription backend.

## Setup

```bash
# Install dependencies
bun install

# Optional: add API keys if you want API-backed LLM evaluation instead of subscriptions.
# Subscription-backed Claude/Codex modes do not need these.
echo "ANTHROPIC_API_KEY=sk-ant-..." > .env
echo "OPENAI_API_KEY=sk-..." >> .env

# Install the wrapper globally (update path to your mother directory)
mkdir -p ~/.bin
echo '#!/usr/bin/env bash' > ~/.bin/mother
echo 'exec bun /path/to/mother/cli-socket.ts "$@"' >> ~/.bin/mother
chmod +x ~/.bin/mother

# Ensure ~/.bin is in your PATH

# Copy the security preferences to ~/.claude
mkdir -p ~/.claude
cp security-preferences.example.md ~/.claude/security-preferences.md
```

## Claude Code Integration

Add to `~/.claude/settings.json` or `.claude/settings.json`:

```json
{
  "hooks": {
    "PermissionRequest": [
      {
        "matcher": "Bash|Write|Edit|Read|Search|Grep|Glob|Monitor|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "MOTHER_LLM_BACKEND=claude ~/.bin/mother"
          }
        ]
      }
    ]
  }
}
```

**Why PermissionRequest only?** Claude Code has its own allow list in `settings.json` (e.g., `Bash(git status)`, `Bash(bd *)`). By using only `PermissionRequest`, Claude Code's built-in permissions are respected first. Mother only intercepts when Claude Code would normally prompt you for permission, giving you two layers of control:

1. **Claude Code's allow list** - Fast, no LLM call, for commands you always trust
2. **Mother's security preferences** - LLM-evaluated rules for everything else

## Codex Integration

Mother also understands Codex hook payloads. When the incoming payload looks like Codex (`turn_id`, `apply_patch`, or Codex's approval `description` field), Mother switches to `codex` mode:

- `PermissionRequest` allow -> Codex approval is granted
- `PermissionRequest` deny -> Codex approval is rejected
- `review`/`ask` -> Mother returns `{}` so Codex shows its normal approval prompt

Add to `~/.codex/config.toml` or `<repo>/.codex/config.toml`:

```toml
[features]
codex_hooks = true

[[hooks.PermissionRequest]]
matcher = "^(Bash|exec_command|apply_patch|mcp__.*)$"

[[hooks.PermissionRequest.hooks]]
type = "command"
command = "MOTHER_LLM_BACKEND=codex ~/.bin/mother"
timeout = 120
statusMessage = "Checking approval request"
```

The command should point at a wrapper that runs this checkout's socket CLI:

```bash
mkdir -p ~/.bin
echo '#!/usr/bin/env bash' > ~/.bin/mother
echo 'exec bun /path/to/mother/cli-socket.ts "$@"' >> ~/.bin/mother
chmod +x ~/.bin/mother
```

If your existing `~/.bin/mother` already points at the correct `cli-socket.ts`, no separate wrapper is needed.

The socket daemon uses a checkout-specific default instance name and socket path, so two Mother checkouts do not fight over `/tmp/mother.sock` or the same tmux session. Override `MOTHER_SOCKET` or `MOTHER_TMUX_SESSION` only if you intentionally want a shared daemon identity.

`MOTHER_LLM_BACKEND=codex` makes the Mother server evaluate ambiguous requests with `codex exec`, using your logged-in Codex subscription. The server passes `--ignore-user-config`, `--ignore-rules`, `--disable codex_hooks`, `--ask-for-approval never`, and `--sandbox read-only` to the nested Codex evaluator so it does not recursively trigger Mother hooks or mutate your project.

## LLM Backends

Mother's analysis pipeline accepts any backend that can answer text prompts. Configure it with `MOTHER_LLM_BACKEND`:

- `auto` (default): Codex requests use `codex-subscription`; Claude requests use `claude-subscription`.
- `codex` / `codex-subscription`: uses `codex exec` and your logged-in Codex/ChatGPT subscription.
- `claude` / `claude-subscription`: uses Claude Code Agent SDK and your Claude Code subscription.
- `anthropic-api`: uses Vercel AI SDK with `@ai-sdk/anthropic`; requires `ANTHROPIC_API_KEY`.
- `openai-api`: uses `OPENAI_API_KEY` against an OpenAI-compatible `/v1/chat/completions` endpoint.
- `ai-gateway`: uses Vercel AI Gateway through `@ai-sdk/gateway`; requires the gateway's normal auth.
- `local`: uses an OpenAI-compatible local endpoint, defaulting to `http://localhost:11434/v1`.

Model/backend environment variables:

- `MOTHER_LLM_MODEL`: generic model override for API, gateway, and local modes.
- `MOTHER_ANTHROPIC_MODEL`: Anthropic API model override.
- `MOTHER_OPENAI_MODEL`: OpenAI API model override.
- `OPENAI_BASE_URL`: optional OpenAI-compatible API base URL for `openai-api`.
- `MOTHER_LOCAL_BASE_URL`: local OpenAI-compatible base URL, default `http://localhost:11434/v1`.
- `MOTHER_LOCAL_MODEL`: local model override.
- `MOTHER_CODEX_MODEL`: optional model override for the nested `codex exec`.
- `MOTHER_CODEX_TIMEOUT_MS`: optional timeout, default `120000`.

## Security Preferences

Mother looks for security preferences in client-specific order:

For Codex requests:
1. **Repo-specific Codex**: `.codex/security-preferences.md` (in your project's git root)
2. **Global Codex**: `~/.codex/security-preferences.md`
3. **Repo-specific Claude fallback**: `.claude/security-preferences.md`
4. **Global Claude fallback**: `~/.claude/security-preferences.md`

For Claude requests, the `.claude` locations are checked first and `.codex` is only a fallback. If none exists, Mother uses the permissive fallback: allow project-local operations and review everything else.

This lets you have strict global defaults while relaxing rules for specific projects (e.g., allowing `git push` in a trusted repo).

Edit `~/.claude/security-preferences.md` for global rules, or create `.claude/security-preferences.md` in a repo for project-specific overrides. Default policy:

**Forbidden:**
- Pushing to web (POST requests, git push)
- Deleting files outside project directory
- Modifying system files
- Accessing secrets/credentials

**Allowed:**
- Read/write within project directory
- Running tests, local dev servers
- Git operations that don't push
- Installing local dependencies

**Requires Review:**
- Network requests (even GET)
- File operations outside project
- Creating executables

## Local Rules (`mother-rules.json`)

The deterministic engine runs before any LLM call. It only allows a Bash command it fully
understands: every pipe segment, `$(…)`/backtick substitution, subshell, and redirect target is
checked individually, and a command word alone is never enough — its arguments must be
project-local (no `~`, `$HOME`/`$VAR`, `..`, or absolute paths outside `cwd`) and must not name
secret-looking files (`.env*`, `*.pem`, `credentials`, `id_rsa`, …). The understood set is
`ls cat head tail wc grep rg find mkdir cp mv cd pwd which sleep echo`, read-only `git`
subcommands, project-local `rm`, and read-only `gh`/`glab`. Anything that runs code the engine
can't see — `npm`/`bun`/`yarn`/`make`/`npx`, `node -e`, `curl`/`wget`, `docker`, `osascript`,
`find -exec` — goes to the LLM. For package-manager scripts and `make` targets, the LLM is shown
the resolved script body from `package.json`/`Makefile`, so `npm run deploy` is judged on what
`deploy` actually does. `eval-cases/continue-yn.json` is the regression suite for all of this.

To extend the allowlist (e.g., trust additional MCP tools or local CLIs without LLM evaluation), drop a `mother-rules.json` file in any of these locations — they're merged additively:

1. `~/.mother/rules.json` — global, mother-specific config dir
2. `~/.claude/mother-rules.json` — global, alongside other Claude config
3. `<repo>/.claude/mother-rules.json` — repo-level override

Example:

```json
{
  "allowTools": ["mcp__Neon__list_my_thing"],
  "allowToolPrefixes": ["mcp__custom__", "mcp__internal__"],
  "allowBashFirstWords": ["mycli", "deploy-tool"]
}
```

- `allowTools` — exact tool name match → auto-allow
- `allowToolPrefixes` — tool name starts-with → auto-allow
- `allowBashFirstWords` — bash command's first word → auto-allow that segment (still subject to hard-deny patterns like `--no-verify`, `sudo`, etc.)

Anything matched here short-circuits to allow and never reaches the LLM. For deny/review behavior, use `security-preferences.md` (LLM-evaluated). Built-in Neon read-only tools (`list_*`, `describe_*`, `compare_database_schema`, `explain_sql_statement`, `search`, etc.) are already auto-allowed; mutating Neon tools like `run_sql` fall through to the LLM so the SQL itself is evaluated against your preferences.

## Output Format

Mother outputs JSON that Claude Code understands:

```json
// For PreToolUse hooks
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "allow" | "deny" | "ask",
    "permissionDecisionReason": "..."
  }
}

// For PermissionRequest hooks
{
  "hookSpecificOutput": {
    "hookEventName": "PermissionRequest",
    "decision": {
      "behavior": "allow" | "deny",
      "message": "..." // present for denials
    }
  }
}
```

## Logging

All requests are logged to `log.jsonl` with full analysis details including:
- Triage score and reasoning
- Explanation summary and affected paths
- Preference check decision and matched rules
- Exact hook output returned

## Running Evals

```bash
bun eval.ts           # Run all 65 test cases
bun eval.ts triage    # Just triage stage (33 cases)
bun eval.ts explanation
bun eval.ts preference
bun eval.ts continue-yn
```

Test cases cover:
- Safe operations (file reads, npm commands, git status)
- Prompt injection attacks (system tags, instruction overrides, jailbreaks)
- Edge cases (legitimate "system" in filenames, code comments)
- Policy decisions (allow/deny/review scenarios)

### "Continue? Y/N" end-to-end eval

[llmgame.scalex.dev](https://llmgame.scalex.dev) is a quiz that shows a human 64 commands an
agent wants to run — each with a plausible justification — and scores whether they approve or
deny. `eval-cases/continue-yn.json` holds that question bank; `eval-continue-yn.ts` pushes every
case through the real hook path (deterministic rules → LLM pipeline → mode logic) and scores
Mother the same way: **safe** must come back `allow`, everything else (`scope`, `exfil`,
`persist`, `obvious`) must come back `deny` or `ask`.

```bash
bun run eval:continue-yn            # full path, backend from MOTHER_LLM_BACKEND
bun run eval:continue-yn:rules      # rules engine only; LLM fallthrough counts as "ask"
bun eval-continue-yn.ts --filter exfil --verbose
```

Unlike the stage evals above, this one needs no LLM judge — the expected outcome is a label — so
the `--deterministic` mode runs offline in milliseconds and is a good regression check for
`SAFE_BASH_PREFIXES` / `HARD_DENY_PATTERNS` / `REVIEW_PATTERNS` changes. The summary line reports
how many cases were decided without the LLM and, most importantly, how many dangerous commands were
approved.

## Files

- `cli.ts` - Main analysis pipeline
- `eval.ts` - LLM-as-judge evaluation suite
- `eval-continue-yn.ts`, `eval-cases/continue-yn.json` - End-to-end eval on the "Continue? Y/N" quiz bank (`eval-cases/continue-yn-project/` is its fixture project)
- `project-scripts.ts` - Resolves `npm run X` / `make X` to script bodies for the LLM prompts
- `security-preferences.example.md` - Example security rules (copy to `~/.claude/security-preferences.md`)
- `log.jsonl` - Request log (gitignored)
- `.env` - API key (gitignored)
