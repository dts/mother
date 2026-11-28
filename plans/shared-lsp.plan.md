# Shared LSP Daemon: One Process, Many Clients

Can we run a single language server that serves Zed, Cursor/VS Code, and CLI
hooks (Claude Code, Codex) simultaneously — collapsing 3× tsserver into 1×?

Short answer: **the LSP protocol fights us, but there are tractable middle
paths**. Don't expect a drop-in multiplexer; expect a hand-built daemon per
language with a thin LSP shim per editor.

## Why naive multiplexing doesn't work

LSP is a stateful 1:1 protocol. A server tracks per-client:

- **Document state**: open documents, version numbers (`didOpen` / `didChange`).
  Two clients editing the same file with diverging version counters confuse
  the server's edit reconciliation.
- **Negotiated capabilities** from `initialize`. Zed and Cursor advertise
  different feature sets. A single server initialized once gets the union or
  intersection — neither matches what each client actually expects.
- **Push notifications** like `textDocument/publishDiagnostics`. The server
  emits "for the client"; there's no addressing scheme for fan-out.
- **Workspace folders** can differ per client (Zed has one project root,
  Cursor opened a sub-directory).
- **Request IDs** are per-connection. Multiplexing requires translating IDs
  in both directions.

You can't just stick a socket in front of `tsserver` and connect three
clients. The state would corrupt within seconds.

## Where the memory actually goes

For TypeScript specifically, `tsserver` holds:

- The TypeScript program (parsed AST, type checker, symbol tables) —
  ~50-80% of the footprint, scales with project size.
- Watched file content and versions — small.
- Per-client open document tracking — tiny.

The expensive thing is the program. Running three tsservers in parallel
duplicates the program three times. **The win from sharing is real: a 2GB
tsserver becomes 2GB total instead of 6GB.** The duplicated state across
clients (open docs, capabilities) is the cheap part.

Pyright, rust-analyzer, gopls have similar shapes: heavy persistent index,
light per-client state.

## Approach 1: LSP-to-LSP proxy with virtual client isolation

A multiplexer process that speaks LSP to N editor clients and maintains one
upstream connection to one real server. Per upstream-server-side state, each
client's documents are mapped to **virtual URIs** so the server tracks them
independently:

- Client A's `file:///foo.ts` → `file:///__client_a__/foo.ts` upstream
- Client B's `file:///foo.ts` → `file:///__client_b__/foo.ts` upstream
- Diagnostics on `__client_a__` route only to A.

This is "the right answer" for protocol fidelity. The complexity:

- **Capability negotiation**: serve each client the upstream capabilities,
  but be ready for a client to ask for something the server didn't advertise
  (because *we* didn't ask for it during a single shared `initialize`).
- **File watching**: the server wants to watch real files, but you're
  feeding it virtual paths. Need to mirror real-file changes into all client
  views, which means file watching is now your job, not the server's.
- **Configuration drift**: `workspace/configuration` requests need per-client
  responses.
- **Multi-root workspaces**: client A and B may have overlapping but
  non-identical workspace folders. The upstream needs to see the union and
  filter responses per client.

This is real software — order of weeks-to-months for one language, much more
for a generic one. No production-quality OSS implementation exists that I'm
aware of. The closest references are research projects and some abandoned
attempts. Don't underestimate this.

## Approach 2: Custom compute daemon, not LSP

Sidestep the LSP protocol entirely. Build a daemon that exposes a simple
RPC ("diagnostics for this file content", "types at this position",
"completions at this position") and is shared by:

- Editors, via a thin per-editor extension that calls the daemon and
  surfaces results in the editor's native diagnostic UI (not via LSP).
- CLI hooks, via direct RPC.

Pros: no protocol contortions; you control the surface area. Pros 2: the
daemon can hold the heavy state once and answer queries cheaply.

Cons: each editor needs a custom extension instead of "just use LSP". Zed,
VS Code, Cursor, JetBrains all have extension systems but they're all
different. You're trading LSP's portability for a smaller, simpler core.

For a personal tooling system this is probably the right tradeoff — you only
have to integrate with the editors you actually use.

## Approach 3: Piggyback on the editor's running LSP

Don't run anything new. The editor is already running tsserver — just steal
its diagnostics.

- **VS Code / Cursor**: extension API exposes `vscode.languages.getDiagnostics()`.
  Write a tiny extension that pushes diagnostics over a Unix socket whenever
  they change. CLI hooks subscribe.
- **Zed**: extension API is more limited; current versions don't expose
  diagnostics externally. Track [zed#extensions issues] for a `diagnostics`
  hook. Workaround: run an external file-watcher that re-runs `tsc --noEmit`
  when Zed isn't open.
- **JetBrains**: has an HTTP API plugin (`Built-in HTTP Server`) that can
  expose diagnostics.

Pros: zero new daemons. The editor is already paying the LSP memory cost,
so the hook is free.

Cons: only works when the editor is open. A headless CLI session can't
reach an LSP that doesn't exist. Per-editor extension code.

This is the **most pragmatic CLI-hook-only path**. It doesn't solve the
"running 3 editors at once" problem, but it nails "agent uses what the
editor is already running."

## Approach 4: Daemonized standalone CLIs (the boring win)

A bunch of language tooling already has daemon modes. Mother could manage a
pool of these as long-lived processes and route post-write checks through
them:

| Tool        | Daemon mode | Notes |
|-------------|-------------|-------|
| `biome`     | `biome start` | Native daemon, JSON-RPC, fast |
| `ruff`      | `ruff server` | Their LSP; can also drive directly |
| `pyright`   | `pyright --watch` | Persistent, recompiles incrementally |
| `tsserver`  | Yes (it's already a daemon — but client-coupled) | Wrap as RPC service |
| `eslint_d`  | Community wrapper | Persistent eslint |
| `gopls`     | Yes (`gopls serve`) | Standard gopls socket mode |
| `rust-analyzer` | Yes | Same |

Run one of each. Mother's socket daemon already exists; add a "checker
daemon" pool alongside. Hook posts file content, gets diagnostics back.

This is a fraction of the work of Approach 1 and captures most of the win
**for the CLI hook use case**. It does not collapse multi-editor LSP
overhead — each editor still runs its own. But it eliminates the
hook spawning fresh processes on every edit.

## Approach 5: Single-language custom multiplexer for the highest-value case

If TypeScript dominates your memory footprint (likely), build Approach 1 just
for TypeScript and only for the editors you use. Skip the generic protocol
fidelity work; cover the 80% of LSP requests Zed and Cursor actually send.

You already have the upstream — `tsserver` itself supports a non-LSP
JSON-based protocol that's actually somewhat easier to multiplex than LSP
because it's request/response with explicit `seq` numbers. Some prior work
(`vtsls`, `coc-tsserver`) speaks this directly.

Specifically: `tsserver --syntaxOnly` or running it via the `typescript`
package's `Service` API gives you a programmable handle. Build a small
JSON-RPC daemon around it that:

- Tracks open files per client connection (set membership, not protocol state)
- Forwards `geterr` / `quickinfo` / `definition` requests, tagging responses
  with the requesting client
- Watches files itself and propagates changes to all client views

Smaller than full LSP multiplexing because you control the protocol on both
sides.

## Comparison

| Approach                              | Effort | Editor coverage | CLI coverage | Memory win   |
|---------------------------------------|--------|-----------------|--------------|--------------|
| 1. Generic LSP multiplexer            | XXXL   | All LSP editors | Yes          | Maximum      |
| 2. Custom compute daemon + extensions | XL     | One ext per editor | Yes       | Maximum      |
| 3. Piggyback on editor LSP            | M      | Per-editor extension | Editor must be open | Zero new |
| 4. Daemonized CLIs (Mother pool)      | S      | None (CLI only) | Yes          | Hook-only    |
| 5. TS-specific multiplexer            | L      | Editors that drop their TS LSP | Yes | Big for TS |

## Constraint, refined

Editor sharing is the "insane step" — the LSP protocol fights you, every
editor is its own integration project, and the win only materializes if
you actually run multiple editors against the same project at the same
time.

**The thing that genuinely matters is turnaround time per file** for the
post-write hook. The agent edits, the hook checks, the agent sees
diagnostics, the agent fixes. Every second in that loop is a second the
agent is either blocked (Codex) or making more edits on top of stale
state (Claude async). Cleanliness of LSP semantics, multi-editor memory
sharing, and protocol fidelity are all secondary.

That points hard at **Approach 4: daemonized checkers in Mother's
existing socket daemon**. Everything else in this doc is context for why
the alternatives aren't worth it.

## Where the latency actually goes

| Tool             | Cold spawn       | Hot daemon | Daemonize? |
|------------------|------------------|------------|------------|
| `biome`          | 50-100ms         | ~10ms      | Skip — already fast |
| `ruff check`     | 50-100ms         | ~10ms      | Skip — already fast |
| `prettier`       | 300-500ms        | ~30ms (`prettierd`) | Marginal |
| `eslint`         | 1-2s             | ~50ms (`eslint_d`) | **Yes** |
| `tsc --noEmit`   | 3-10s (project-dependent) | ~100ms incremental | **Yes, biggest win** |
| `pyright`        | 2-5s             | ~100ms     | **Yes** |
| `rust-analyzer`  | 5-30s            | ~100ms     | **Yes** |
| `gopls`          | 1-5s             | ~50ms      | **Yes** |

The pattern: cold-start dominates for anything with whole-program
analysis. Per-file linters/formatters (`ruff`, `biome`) don't benefit
much because they have nothing to cache. Spend daemon-pool effort on
the heavy hitters.

## Daemon pool design

A new subsystem inside Mother's existing socket daemon
(`agent-server.ts` / `cli-socket.ts`). Hook posts a short JSON
payload, daemon routes to the right checker, returns diagnostics.

```
post-write-hook.ts
   │
   │ Unix socket (existing /tmp/mother.sock)
   ▼
agent-server.ts
   │
   ├─ checker-pool/
   │    │
   │    ├─ tsserver  ─── per project root, LRU(N=4), idle TTL=15min
   │    ├─ pyright   ─── per project root, LRU(N=4), idle TTL=15min
   │    ├─ eslint_d  ─── per project root (eslint config-scoped)
   │    └─ prettierd ─── single global instance
   │
   └─ existing analysis pipeline (unchanged)
```

### Lifecycle

- **Spawn lazily.** First request for a (checker, project root) pair
  starts the daemon, all subsequent requests reuse it.
- **LRU eviction** per checker type. Cap at e.g. 4 hot project roots per
  checker. Working on a 5th checkout evicts the oldest. Idle daemons
  (no requests for 15 minutes) get evicted preemptively.
- **Health checks.** Heartbeat each daemon every 30s; restart on
  crash/unresponsive. tsserver in particular leaks; expect to recycle.
- **Crash isolation.** Each daemon is a child process; one tsserver
  going OOM doesn't take down the others or Mother itself.

### Multi-checkout case

This is exactly the scenario you're hitting. With LRU=4 per checker:

- Editing actively in 2 worktrees → both stay hot, sub-second checks.
- Switching to a 3rd worktree → first edit is slow (cold spawn), then hot.
- Switching back to one of the original 2 within 15min → still hot.
- A long-idle worktree that gets a single edit → slow once, gone again.

This isn't perfect — it doesn't dedupe state across checkouts of the
same repo (each tsconfig is its own project) — but it converts "every
checkout permanently holds 2GB" into "the N checkouts you're actually
touching hold 2GB each, the rest are cold."

If multi-checkout memory is the real pain, lower N to 2 and accept slow
first-edits when you swap. Tunable per-machine.

### Wire protocol

Hook → daemon, over the existing Mother socket:

```json
{
  "type": "check",
  "checker": "tsc",
  "project_root": "/path/to/repo",
  "file_path": "/path/to/repo/src/foo.ts",
  "content_hash": "sha256:..."
}
```

Daemon → hook:

```json
{
  "type": "diagnostics",
  "diagnostics": [
    { "file": "src/foo.ts", "line": 12, "col": 5, "severity": "error",
      "message": "Type 'string' is not assignable to type 'number'.",
      "code": "TS2322" }
  ],
  "checker_status": "ok",
  "duration_ms": 87
}
```

Hook formats this into the `additionalContext` JSON the model sees.

### Per-checker integration

- **tsc / tsserver**: speak `tsserver`'s native JSON protocol over
  stdin/stdout. Send `open`, then `geterr` on edited files. Already a
  daemon by design — just need to keep the process around and route
  requests. (`vtsls`, `coc-tsserver` are existing references for the
  protocol.)
- **pyright**: run `pyright --watch <project>` and parse the streamed
  output, OR run pyright's LSP and speak LSP to it. LSP is cleaner.
- **eslint**: use `eslint_d` if available; else spawn fresh and accept
  the 1-2s cost. Prefer the existing community daemon over reimplementing.
- **prettierd**: similar story; existing daemon, well-debugged.
- **rust-analyzer / gopls**: speak their LSP. Both are already daemons.

For the LSP-speaking ones, you're effectively building a tiny LSP
client per checker — but a *programmatic* one driven by hook payloads,
not a multi-client mux. Much simpler than Approach 1.

## Recommendation (revised)

Build only Approach 4. Concretely:

1. Extend `agent-server.ts` with a `checker-pool` subsystem.
2. Start with the highest-pain checker first — almost certainly `tsc`
   for this codebase. Get one tsserver-per-project-root working,
   measure the cold→hot speedup on a real edit. Validate the design
   before adding more.
3. Add `pyright`, `eslint_d`, `prettierd` once tsc proves out.
4. Wire `post-write-hook.ts` to post to the pool; fall back to direct
   cold-spawn if the daemon is unhealthy.
5. LRU=4, idle-TTL=15min as starting defaults; tune from real use.

Skip Approaches 1, 2, 3, 5 entirely until and unless multi-editor memory
becomes the dominant pain — at which point the right next step is
probably Approach 3 (small editor extension exposing diagnostics on a
socket the hook can read), not Approach 1 or 5. The daemon pool from
Approach 4 has by then become the abstraction that approach 3 plugs
into.

## Open questions

- **tsserver's leak rate** under sustained per-edit `geterr` queries —
  does recycling every N hours suffice, or do we need every N edits?
  Measure once running.
- **Project root detection** — for the agent's edit on `apply_patch`,
  which `tsconfig.json` does the file belong to? Walk up from the file
  path looking for the nearest `tsconfig.json` with `include`/`files`
  matching. Cache the result per file.
- **Content vs disk** — does the daemon check the on-disk file (post
  edit, since the write already happened) or accept content from the
  hook payload? On-disk is simpler; the file is already correct by
  the time PostToolUse fires.
- **Cross-session state** — Mother's socket daemon is per-checkout.
  Two checkouts of the same Mother repo would each spawn their own
  daemon pool. That's fine: the daemons themselves are cheap, the
  language-server children inside them are the cost. They're per
  project root anyway.
