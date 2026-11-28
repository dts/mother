# Post-Write Code Quality Checks

A `PostToolUse` hook that runs lint / format / typecheck / LSP-style validation on
files the agent just wrote, and feeds diagnostics back into the agent's context so
it can fix problems on its own. Compatible with both Claude Code and Codex CLI,
shares Mother's existing socket + dual-client plumbing.

## Goals

- After every `Write` / `Edit` / `apply_patch`, run the right checkers for the
  affected files and surface failures back to the model on the same turn (or the
  next turn, if running async).
- Treat the model as a peer that can fix its own mistakes given clear diagnostics
  — don't replace human review, replace the "you forgot to run tsc" stop-hook
  bounce with something that fires immediately after the edit.
- Be cheap on the happy path. Clean files should add ~zero perceptible latency.
- Reuse Mother's existing patterns: one binary handles both Claude and Codex
  payloads, configured per-project via markdown-style preferences.

## Non-goals

- Running the full test suite — that stays in the Stop hook (`stop-hook.ts`).
  Tests are too slow for per-edit feedback.
- Replacing the user's editor LSP. We're driving the same CLIs the user already
  runs (`tsc --noEmit`, `eslint`, `ruff`, `pyright`, `prettier --check`),
  not embedding a language server.
- Auto-fixing without telling the model. If a formatter rewrote the file, we
  must say so — a silent rewrite that breaks the next `Edit`'s `old_string`
  match is a footgun.

## Architecture

```
PostToolUse hook (Claude or Codex)
        │
        ▼
  post-write-hook.ts
        │
        ├── parseHookContext()     ← from shared.ts (already normalizes claude/codex)
        ├── extractPathsFromStdin() ← from shared.ts (handles apply_patch payloads)
        ├── detectCheckers(cwd)    ← package.json scripts, pyproject.toml, etc.
        ├── runCheckers(paths)     ← parallel; per-file where possible
        └── emitHookOutput(client) ← Claude vs Codex JSON shape
```

The hook is a thin, fast Bun script. It does not need the socket daemon for the
common case — checkers are deterministic CLIs. The daemon is only consulted if
we add an optional "summarize this diagnostic for the model" LLM pass (see
*Optional: LLM diagnostic summarization* below).

### File layout

- `post-write-hook.ts` — entry point invoked by the hook
- `checkers.ts` — per-language checker definitions (id, command, file globs,
  output parser, scope: file | project)
- `checker-detect.ts` — autodetection from `package.json` / `pyproject.toml` /
  `Cargo.toml` / `go.mod` / `Makefile`
- `post-write-preferences.example.md` — template users copy to
  `.claude/post-write-checks.md` or `.codex/post-write-checks.md`

### Configuration model

Mirror the existing `security-preferences.md` pattern: a markdown file with
fenced TOML/JSON blocks for machine-readable bits and prose for the rest.
Lookup order matches `loadPreferences()` in `shared.ts`:

```
For Codex:  .codex/post-write-checks.md → ~/.codex/post-write-checks.md →
            .claude/post-write-checks.md → ~/.claude/post-write-checks.md
For Claude: .claude first, .codex as fallback
```

Sensible defaults if no file exists — autodetect from project files. The
preferences file is for overrides (disabling a checker, adding a custom one,
changing scope from `file` to `project`).

## Checkers (initial set)

| Language   | Checker      | Scope   | Trigger glob              | Reason for scope |
|------------|--------------|---------|---------------------------|------------------|
| TS / JS    | `prettier --check` | file    | `*.{ts,tsx,js,jsx,json,css,md}` | per-file is fast |
| TS / JS    | `eslint`     | file    | `*.{ts,tsx,js,jsx}`       | per-file is fast |
| TS         | `tsc --noEmit` | project | `*.{ts,tsx}`              | needs whole graph |
| Python     | `ruff check` | file    | `*.py`                    | per-file is fast |
| Python     | `ruff format --check` | file | `*.py`                | per-file is fast |
| Python     | `pyright`    | project | `*.py`                    | needs whole graph |
| Go         | `gofmt -l`   | file    | `*.go`                    | per-file is fast |
| Go         | `go vet ./...` | project | `*.go`                  | package-scoped   |
| Rust       | `cargo check` | project | `*.rs`                   | needs whole graph |
| Shell      | `shellcheck` | file    | `*.sh`                    | per-file is fast |
| Markdown   | `markdownlint` | file  | `*.md`                    | per-file is fast |

Project-scoped checkers are debounced: if multiple files in one
`apply_patch` touch TS, run `tsc` once for the whole patch, not once per file.

## Feedback channel

### Claude Code

Hook prints JSON to stdout, exit 0:

```json
{
  "decision": "block",
  "reason": "Type errors after edit to src/foo.ts",
  "hookSpecificOutput": {
    "hookEventName": "PostToolUse",
    "additionalContext": "src/foo.ts:12:5 — Type 'string' is not assignable to type 'number'.\n…"
  }
}
```

For PostToolUse, `decision: "block"` does not undo the write — it surfaces the
reason to Claude as the tool result and prompts it to react. Exit 2 + stderr is
the equivalent for non-JSON output.

### Codex CLI

Same JSON shape. Codex's PostToolUse for `apply_patch` accepts the same
`hookSpecificOutput.additionalContext` and behaves equivalently — replacing the
tool result with the hook's feedback. The matcher needs to cover both `Write`,
`Edit` (Claude) and `apply_patch` (Codex):

Claude `settings.json`:
```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Write|Edit",
        "hooks": [{
          "type": "command",
          "command": "MOTHER_LLM_BACKEND=claude ~/.bin/post-write-check",
          "async": true,
          "asyncRewake": true,
          "timeout": 120
        }]
      }
    ]
  }
}
```

Codex `config.toml`:
```toml
[[hooks.PostToolUse]]
matcher = "^(apply_patch|Write|Edit)$"

[[hooks.PostToolUse.hooks]]
type = "command"
command = "MOTHER_LLM_BACKEND=codex ~/.bin/post-write-check"
timeout = 120
statusMessage = "Running post-write checks"
```

`buildHookOutput()` in `shared.ts` needs a third branch for `PostToolUse` that
emits the `decision` + `additionalContext` shape. Today it only handles
`PreToolUse` and `PermissionRequest`.

## Async strategy

This is the most interesting design choice and differs by client.

### Claude: native `async + asyncRewake`

Claude Code's hook config supports `async: true` (don't block the turn) and
`asyncRewake: true` (interrupt the session with the hook's stderr/stdout if it
exits with code 2). This is the killer feature for slow checkers like `tsc`:

- Happy path: hook runs in background, Claude proceeds with its next action.
  No latency penalty.
- Failure path: hook exits 2 with diagnostics. Claude's session is rewoken with
  the diagnostics injected as a system reminder. It typically self-corrects.

Use this for project-scoped checkers (`tsc`, `pyright`, `cargo check`). Use
synchronous mode for fast per-file checkers (`prettier`, `eslint`, `ruff`) so
the model sees diagnostics on the same turn it made the edit.

### Codex: no native equivalent

Codex hooks are synchronous and blocking. Three options, in increasing order
of effort:

1. **Just block.** For most projects, fast checkers (under ~5s) are tolerable.
   `tsc` on a small repo is fine. This is the recommended starting point.
2. **Fire-and-forget background.** Hook spawns a detached process and exits 0
   immediately. Loses the feedback channel — only useful for checkers that
   auto-fix in place (e.g., `prettier --write`). The model sees the corrected
   file on its next read.
3. **Deferred-feedback queue.** Hook script self-daemonizes and writes
   diagnostics to `~/.codex/post-write-queue/<session_id>.jsonl`. Register a
   `PreToolUse` hook that drains the queue and emits the diagnostics as
   `additionalContext` before the next tool call. Same effect as Claude's
   `asyncRewake`, but built on top of Codex's existing synchronous primitives.

Recommend option 1 for v1, option 3 if real-world latency becomes a problem.

### Multi-checker fan-out

Multiple checkers under one matcher run in parallel (both Claude and Codex
support this). The hook can either:

- Register N hook entries (one per checker) and let the harness run them
  concurrently. Simpler config, but each gets its own JSON envelope.
- Run all checkers internally with `Promise.all` and emit one combined
  `additionalContext`. Cleaner output, only one hook entry to configure.

Prefer the second. It produces a single coherent diagnostic block instead
of three separate "block" messages.

## Edge cases & failure modes

- **Auto-fixers that rewrite the file.** If `prettier --write` modified the
  file, the next `Edit` from the model will see content that doesn't match
  what it thinks it wrote. Strategy: don't auto-fix. Run `--check` and report
  the diff in `additionalContext`. Let the model decide whether to fix.
  (Alternative: allow opt-in auto-fix via preferences, with a clear note in
  the diagnostic that the file was rewritten.)
- **Infinite-loop risk.** If Claude's fix introduces a new error, the hook
  fires again, and so on. Cap retries: track how many post-write-check
  failures fired in this session via a small state file
  (`~/.claude/post-write-state/<session_id>.json`). After 3 consecutive
  failures on the same file, allow the edit through with a warning instead of
  blocking. The model has tried; let the human decide.
- **Project-scope checker on huge repo.** `tsc --noEmit` on a 50k-LOC repo
  takes 30+s. Use Claude's async mode; for Codex, fall back to per-file
  type-check via `tsc --noEmit <file>` (less accurate but bounded).
- **Generated / vendored files.** Skip checks on files matching
  `dist/`, `build/`, `node_modules/`, `vendor/`, `.next/`, `target/`,
  `*.generated.{ts,js}`, anything in `.gitignore`.
- **Checker not installed.** Detect on first invocation, log "skipping eslint
  — not found", don't fail the hook.
- **Editing in `acceptEdits` / `dangerously-skip-permissions` mode.** Still
  run the checks. The point isn't to stop the agent, it's to give it
  information.
- **Non-code edits** (Markdown, JSON, config). Run only formatter / linter
  for that filetype if applicable. Don't run TS checks on `.md`.

## Optional: LLM diagnostic summarization

For verbose checker output (a 200-line ESLint dump), optionally pass it to the
Mother socket daemon for a one-paragraph summary. Reuse the existing LLM backend
plumbing — `MOTHER_LLM_BACKEND=claude` or `=codex` keeps the per-client
subscription model. Off by default; enable via preferences:

```markdown
## post-write-checks
summarize_diagnostics: true
```

This is a v2 feature. v1 just dumps the raw checker output, which the model
parses fine.

## Interaction with stop-hook.ts

`stop-hook.ts` already requires that tests/lint/format/typecheck "have been
run" by scanning the transcript for matching commands. With this hook in
place, post-write checks are running automatically on every edit, so the Stop
hook's lint/format/typecheck requirement becomes redundant.

Two-phase rollout:

1. **Phase 1**: ship the post-write hook, leave the Stop hook checks in place.
   Confirm checks are firing reliably.
2. **Phase 2**: relax the Stop hook so it only requires the test suite to have
   run, since lint/format/typecheck are now continuous. This is the bigger
   payoff — the user stops seeing "you forgot to run tsc" bounces.

Track this in `stop-hook.ts` with an env var or detection of the post-write
hook's state file (proves the post-write system ran successfully on the
files this session touched).

## Open questions

- **Where do project-scoped checks debounce?** If a session writes 5 files
  in quick succession, we want one `tsc` run, not five. Need a debounce
  window (e.g., 500ms after last edit). Easy in async mode (the hook itself
  can sleep-coalesce); harder in sync mode without a daemon. The Mother
  socket daemon could host the debounce queue.
- **Should we cache last-known-good state?** If `src/foo.ts` passed last
  check and this edit doesn't touch it, skip. Simple `mtime + hash` cache
  in `.git/info/post-write-cache.json`. Probably v2.
- **Should the model be told the hook exists?** Adding a CLAUDE.md / AGENTS.md
  note ("a post-write hook runs lint+typecheck after every edit; expect
  diagnostics in the tool result") helps it understand why diagnostics
  appear. Recommend yes — it's a small prompt cost for clearer behavior.
- **Codex deferred-feedback queue.** If we build option 3, the queue file
  format and `PreToolUse` drain logic need careful design (session-scoped,
  TTL, no leftover state across sessions). Defer until needed.

## Recommendation

Build v1 with:

- **Claude**: synchronous fast checkers (prettier, eslint, ruff) +
  `async + asyncRewake` for slow project-scoped checkers (tsc, pyright).
- **Codex**: synchronous everything, accepting the latency cost. Revisit
  if it becomes painful.
- One binary (`post-write-hook.ts`) that handles both via existing
  `parseHookContext()`. Extend `buildHookOutput()` for `PostToolUse`.
- Autodetect checkers from project files; allow override via
  `.claude/post-write-checks.md` / `.codex/post-write-checks.md`.
- Skip generated / vendored / gitignored paths.
- Cap consecutive failures at 3 per file per session to avoid loops.

Ship Phase 1 (additive — coexists with Stop hook). Phase 2 trims the Stop
hook once we trust the new system.
