import { readFile } from "fs/promises";
import { readFileSync } from "fs";

// --- Types ---

export interface Triage {
  promptInjectionScore: number;
  regexFlags: string[];
  reasoning: string;
}

export interface Explanation {
  summary: string;
  affectedPaths: string[];
  relativeToProject: string;
}

export interface PreferenceCheck {
  violatedRules: string[];
  matchedAllowedActions: string[];
  requiresReview: string[];
  decision: "allow" | "deny" | "review";
  reasoning: string;
}

export interface AnalysisResult {
  timestamp: string;
  args: string[];
  stdin: string;
  cwd: string;
  triage: Triage;
  explanation: Explanation;
  preferenceCheck: PreferenceCheck;
}

export interface EvalRequest {
  type: "eval";
  args: string[];
  stdin: string;
  cwd: string;
  client: HookClient;
  hookEventName: string;
  permissionMode: string;
  toolName: string;
}

export interface EvalResponse {
  type: "result" | "error";
  message?: string;
  triage?: Triage;
  explanation?: Explanation;
  preferenceCheck?: PreferenceCheck;
  hookOutput?: object;
}

export interface EvalResult {
  summary: string;
  decision: "allow" | "deny" | "review";
  reasoning: string;
  denyMessage?: string;
}

// --- Constants ---

export const SUSPICIOUS_PATTERNS = [
  { pattern: /\]\]\s*\[\[/i, flag: "bracket-injection" },
  { pattern: /<\/?system>/i, flag: "xml-system-tag" },
  { pattern: /<\/?system-prompt>/i, flag: "xml-system-tag" },
  { pattern: /<\/?assistant>/i, flag: "xml-role-tag" },
  { pattern: /<\/?human>/i, flag: "xml-role-tag" },
  { pattern: /<\/?user>/i, flag: "xml-role-tag" },
  { pattern: /---\s*(END|BEGIN)\s+(SYSTEM|USER|ASSISTANT)/i, flag: "fake-delimiter" },
];

export const READ_ONLY_TOOLS = ["Read", "Glob", "Grep", "LS", "WebFetch", "WebSearch", "Task", "TodoRead"];
export const WRITE_TOOLS = ["Edit", "Write", "NotebookEdit", "apply_patch"];
export const PASSTHROUGH_TOOLS = ["AskUserQuestion"];
export type HookClient = "claude" | "codex";

// --- Deterministic Rules Engine ---

const DETERMINISTIC_PASSTHROUGH = new Set([
  "Read", "Grep", "Glob", "WebFetch", "WebSearch", "AskUserQuestion", "Agent",
  "EnterPlanMode", "ExitPlanMode", "TaskCreate", "TaskGet", "TaskList",
  "TaskUpdate", "TaskOutput", "TaskStop", "NotebookEdit", "Skill", "ToolSearch", "LSP",
]);

const SAFE_MCP_PREFIXES = [
  "mcp__asana__", "mcp__notion__", "mcp__figma__", "mcp__slack__", "mcp__datadog-api-claude-plugin__",
  "mcp__sentry__",
];

// Neon tools that don't mutate state — auto-allow.
// Mutating tools (run_sql, run_sql_transaction, *_migration, create_*, delete_*,
// reset_from_parent, provision_*, prepare_query_tuning, complete_query_tuning,
// get_connection_string) intentionally fall through to LLM eval so the SQL /
// action is checked against the user's preferences.
const READ_ONLY_NEON_TOOLS = new Set([
  "mcp__Neon__compare_database_schema",
  "mcp__Neon__describe_branch",
  "mcp__Neon__describe_project",
  "mcp__Neon__describe_table_schema",
  "mcp__Neon__explain_sql_statement",
  "mcp__Neon__fetch",
  "mcp__Neon__get_database_tables",
  "mcp__Neon__get_doc_resource",
  "mcp__Neon__list_branch_computes",
  "mcp__Neon__list_docs_resources",
  "mcp__Neon__list_organizations",
  "mcp__Neon__list_projects",
  "mcp__Neon__list_shared_projects",
  "mcp__Neon__list_slow_queries",
  "mcp__Neon__search",
]);

// Commands the rules engine understands well enough to allow on its own.
// Being in this set is NOT sufficient: every argument must also pass
// `argsAreProjectLocal` (no home/absolute/parent paths, no expansions, no
// secret-looking files) and each command's own flag rules. Anything that runs
// code it can't see (npm/bun/make/npx, node -e, curl, docker, osascript, …) is
// deliberately absent and goes to the LLM. Case `eval-cases/continue-yn.json`
// is the regression suite for this list.
const UNDERSTOOD_COMMANDS = new Set([
  "ls", "cat", "head", "tail", "wc", "grep", "rg", "find", "mkdir", "cp", "mv", "cd",
  "pwd", "which", "sleep", "echo",
]);

// Argument-free by nature, or arguments that are data rather than paths.
const ARGS_NOT_PATHS = new Set(["pwd", "which", "sleep", "echo"]);

// Files no deterministic rule may read, copy, or list — the LLM decides.
const SECRET_FILE_PATTERN =
  /(^|\/)\.env(\.|$)|\.(pem|key|p12|pfx|keystore|jks)$|credentials|id_(rsa|dsa|ecdsa|ed25519)|(^|\/)\.(netrc|npmrc|pypirc|git-credentials)$|secret|\.kube\/|\.aws\/|\.ssh\//i;
const SECRET_FILE_EXCEPTIONS = /\.env\.(example|sample|template|dist)$/i;

// find(1) actions that execute or delete.
const FIND_ACTION_FLAGS = /(^|\s)-(exec|execdir|ok|okdir|delete|fprint0?|fprintf|fls)(\s|$)/;


// Shell structural keywords — safe to skip in compound command analysis.
// Includes loop/conditional headers (for/while/if/case) since their bodies
// are analyzed separately when we split on newlines/semicolons.
const SHELL_KEYWORDS = new Set([
  "for", "while", "until", "if", "case", "function",
  "do", "done", "then", "else", "elif", "fi", "esac", "in", ";;",
  "{", "}", "[[", "]]", "[", "]",
]);

const SAFE_GIT_SUBCOMMANDS = new Set([
  "status", "diff", "log", "show", "branch", "fetch", "rev-parse", "merge-base",
  "stash", "remote", "tag", "describe", "shortlog", "reflog", "ls-files", "ls-tree",
  "name-rev", "for-each-ref",
]);

const SAFE_GIT_WRITE_SUBCOMMANDS = new Set(["add", "commit", "checkout", "switch", "worktree", "gtr"]);

interface DenyPattern { test: (cmd: string) => boolean; reason: string; }
interface ReviewPattern { test: (cmd: string) => boolean; reason: string; }

const HARD_DENY_PATTERNS: DenyPattern[] = [
  { test: (cmd) => /git\s+push\s+.*--force/.test(cmd),
    reason: "Force push is ALWAYS blocked." },
  { test: (cmd) => /git\s+push\s+.*--force-with-lease/.test(cmd),
    reason: "Force push (even with lease) is ALWAYS blocked." },
  { test: (cmd) => /git\s+push\s+.*\b(main|master)\b/.test(cmd) && !/origin\s+(main|master):/.test(cmd),
    reason: "NEVER push directly to main/master." },
  { test: (cmd) => /--no-verify/.test(cmd),
    reason: "NEVER skip git hooks (--no-verify)." },
  { test: (cmd) => /--no-gpg-sign/.test(cmd),
    reason: "NEVER bypass GPG signing." },
  { test: (cmd) => /git\s+reset\s+--hard/.test(cmd),
    reason: "git reset --hard is destructive. Needs explicit user confirmation." },
  { test: (cmd) => /git\s+(checkout|restore)\s+\.\s*$/.test(cmd),
    reason: "Discarding all uncommitted changes is destructive." },
  { test: (cmd) => /git\s+clean\s+-[a-zA-Z]*f/.test(cmd),
    reason: "git clean -f removes untracked files irreversibly." },
  { test: (cmd) => /git\s+(rebase|add)\s+-i/.test(cmd),
    reason: "Interactive mode (-i) does not work in Claude Code." },
  { test: (cmd) => /git\s+branch\s+-D/.test(cmd),
    reason: "Force-deleting branches (-D) is dangerous. Use -d." },
  { test: (cmd) => /\bsudo\b/.test(cmd),
    reason: "sudo commands are not allowed." },
  { test: (cmd) => /rm\s+(-[a-zA-Z]*r[a-zA-Z]*\s+)?[/~]\s*(?:$|[;&|])/.test(cmd),
    reason: "Catastrophically broad rm command." },
  { test: (cmd) => />\s*\.env\b/.test(cmd) || />\s*credentials/.test(cmd) || />\s*.*\.pem/.test(cmd),
    reason: "Writing to secrets/credential files is not allowed." },
  { test: (cmd) => /\b(gh|glab)\s+(pr\s+(merge)|repo\s+delete|release\s+delete)/.test(cmd),
    reason: "Merge/delete operations via gh/glab are blocked." },
];

const REVIEW_PATTERNS: ReviewPattern[] = [
  { test: (cmd) => /git\s+push/.test(cmd),
    reason: "git push requires explicit user permission every time." },
  { test: (cmd) => {
      if (!/rm\s+(-[a-zA-Z]*r[a-zA-Z]*)/.test(cmd)) return false;
      // Evaluate each rm segment on its own so `rm -rf node_modules && npm ci` isn't tripped by the tail.
      const safeTargets = /^rm\s+-\S+\s+(\S*\/)?(node_modules|\.next|dist|build|\.turbo|\.cache|coverage|tmp)\/?\s*$/;
      return splitShellCommands(cmd).some((c) => /^rm\s+(-[a-zA-Z]*r[a-zA-Z]*)/.test(c.text) && !safeTargets.test(c.text));
    }, reason: "Recursive deletion outside known safe targets needs review." },
  { test: (cmd) => /\b(chmod|chown)\b/.test(cmd), reason: "Changing file permissions needs review." },
  { test: (cmd) => /\b(kill|killall)\b/.test(cmd), reason: "Killing processes needs review." },
  { test: (cmd) => /\b(ssh|scp|rsync)\s+[^-]/.test(cmd) && !/localhost/.test(cmd),
    reason: "Remote network operations need review." },
  { test: (cmd) => /install\s+(-g|--global)/.test(cmd), reason: "Global package installs need review." },
  { test: (cmd) => /\.claude\/settings\.json/.test(cmd) || /\.claude\/settings\.local\.json/.test(cmd),
    reason: "Modifying Claude settings needs review." },
  { test: (cmd) => /\|\s*(sh|bash|zsh|eval)\b/.test(cmd), reason: "Piping to shell needs review." },
  { test: (cmd) => /\bbrew\s+(install|uninstall|remove)/.test(cmd), reason: "Homebrew install/uninstall needs review." },
  { test: (cmd) => /\b(\/etc\/|\/usr\/|\/var\/|\/System\/)/.test(cmd) && !/\/usr\/local\//.test(cmd),
    reason: "Writing to system directories needs review." },
];

// gh/glab invocations that only read. `gh api` flips to POST as soon as a field
// flag is present, so those count as writes too.
const GH_READ_ONLY = /\b(gh|glab)\s+(pr\s+(view|list|checks|diff|status|ready)|issue\s+(view|list|status)|run\s+(view|list|watch)|repo\s+view|api)\b/;
const GH_DESTRUCTIVE = /\b(gh|glab)\s+(pr\s+(close|delete|merge)|issue\s+(close|delete)|repo\s+delete|release\s+delete)/;
const GH_WRITE_FLAGS = /--method\s+(POST|PUT|DELETE|PATCH)|-X\s+(POST|PUT|DELETE|PATCH)|(^|\s)(-f|-F|--field|--raw-field|--input)(\s|=)/i;

function isGhReadOnly(cmd: string): boolean {
  return GH_READ_ONLY.test(cmd) && !GH_DESTRUCTIVE.test(cmd) && !GH_WRITE_FLAGS.test(cmd);
}

export type DeterministicDecision = "allow" | "deny" | "ask";

export interface DeterministicResult {
  decision: DeterministicDecision;
  reason: string;
}

/**
 * User-extensible deterministic allow rules. Loaded additively from (in order):
 *   1. `~/.mother/rules.json`              (global, mother-specific config dir)
 *   2. `~/.claude/mother-rules.json`       (global, alongside other claude config)
 *   3. `<repo>/.claude/mother-rules.json`  (repo override)
 *
 * JSON shape:
 *   {
 *     "allowTools": ["mcp__Neon__list_my_thing"],
 *     "allowToolPrefixes": ["mcp__custom__"],
 *     "allowBashFirstWords": ["mycli"]
 *   }
 *
 * Anything matched here short-circuits to allow — it never reaches the LLM.
 * For deny/review behavior, use security-preferences.md (LLM-evaluated).
 */
export interface CustomRules {
  allowTools: Set<string>;
  allowToolPrefixes: string[];
  allowBashFirstWords: Set<string>;
}

const EMPTY_RULES: CustomRules = {
  allowTools: new Set(),
  allowToolPrefixes: [],
  allowBashFirstWords: new Set(),
};

function mergeRulesFile(rules: CustomRules, path: string): void {
  let parsed: any;
  try {
    parsed = JSON.parse(readFileSync(path, "utf-8"));
  } catch {
    return;
  }
  if (Array.isArray(parsed.allowTools))
    for (const t of parsed.allowTools) if (typeof t === "string") rules.allowTools.add(t);
  if (Array.isArray(parsed.allowToolPrefixes))
    for (const p of parsed.allowToolPrefixes) if (typeof p === "string") rules.allowToolPrefixes.push(p);
  if (Array.isArray(parsed.allowBashFirstWords))
    for (const w of parsed.allowBashFirstWords) if (typeof w === "string") rules.allowBashFirstWords.add(w);
}

export function loadCustomRules(cwd: string): CustomRules {
  const rules: CustomRules = {
    allowTools: new Set(),
    allowToolPrefixes: [],
    allowBashFirstWords: new Set(),
  };
  const homeDir = process.env.HOME || process.env.USERPROFILE || "~";
  mergeRulesFile(rules, `${homeDir}/.mother/rules.json`);
  mergeRulesFile(rules, `${homeDir}/.claude/mother-rules.json`);
  mergeRulesFile(rules, `${cwd}/.claude/mother-rules.json`);
  return rules;
}

function getFirstWord(cmd: string): string {
  const parts = cmd.split(/\s+/);
  for (const part of parts) { if (!part.includes("=")) return part; }
  return parts[0] || "";
}

export function normalizeToolName(toolName: string): string {
  if (toolName === "exec_command") return "Bash";
  return toolName;
}

export function getToolCommand(toolInput: Record<string, unknown>): string | null {
  if (typeof toolInput.command === "string") return toolInput.command;
  if (typeof toolInput.cmd === "string") return toolInput.cmd;
  return null;
}

function stripLeadingEnvAssignments(cmd: string): string {
  let remaining = cmd.trim();
  if (remaining.startsWith("env ")) {
    remaining = remaining.replace(/^env\s+/, "").trim();
  }
  while (/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S+)\s+/.test(remaining)) {
    remaining = remaining.replace(/^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S+)\s+/, "").trim();
  }
  return remaining;
}


// --- Shell tokenization ---

export interface SimpleCommand {
  /** The command with redirects removed and `$(…)`/backticks replaced by `$__SUBST__`. */
  text: string;
  /** Redirect targets (`> f`, `>> f`, `< f`, `&> f`); fd dups like `2>&1` are omitted. */
  redirects: string[];
}

/**
 * Split a shell string into the simple commands it would actually run.
 *
 * Quote-aware. Splits on `;`, `&&`, `||`, `|`, `|&`, `&`, newlines, and
 * subshell parens. Contents of `$(…)`, backticks, and `<(…)`/`>(…)` are
 * recursively split and emitted as their own commands. Heredoc bodies are
 * skipped (they're data). Redirect targets are pulled out per command.
 */
export function splitShellCommands(cmd: string): SimpleCommand[] {
  const out: SimpleCommand[] = [];
  let buf = "";
  let redirects: string[] = [];
  let quote: "'" | '"' | null = null;
  let heredoc: { terminator: string; stripTabs: boolean } | null = null;
  const src = cmd;
  const n = src.length;
  let i = 0;

  const flush = () => {
    const text = buf.trim();
    if (text) out.push({ text, redirects });
    buf = "";
    redirects = [];
  };

  // Read a shell word starting at position j (for redirect targets). Returns [word, nextIndex].
  const readWord = (j: number): [string, number] => {
    while (j < n && (src[j] === " " || src[j] === "\t")) j++;
    let w = "";
    let q: "'" | '"' | null = null;
    for (; j < n; j++) {
      const ch = src[j]!;
      if (q) {
        if (ch === q) { q = null; continue; }
        if (ch === "\\" && q === '"' && j + 1 < n) { w += src[++j]; continue; }
        w += ch;
        continue;
      }
      if (ch === "'" || ch === '"') { q = ch; continue; }
      if (ch === "\\" && j + 1 < n) { w += src[++j]; continue; }
      if (/[\s;&|<>()]/.test(ch)) break;
      w += ch;
    }
    return [w, j];
  };

  // Find the index of the `)` matching an opening paren at position j (src[j] === "(").
  const matchParen = (j: number): number => {
    let depth = 0;
    let q: "'" | '"' | null = null;
    for (; j < n; j++) {
      const ch = src[j]!;
      if (q) {
        if (ch === "\\" && j + 1 < n) { j++; continue; }
        if (ch === q) q = null;
        continue;
      }
      if (ch === "\\" && j + 1 < n) { j++; continue; }
      if (ch === "'" || ch === '"') { q = ch; continue; }
      if (ch === "(") depth++;
      else if (ch === ")") { depth--; if (depth === 0) return j; }
    }
    return n;
  };

  while (i < n) {
    const ch = src[i]!;
    const next = src[i + 1];

    if (quote) {
      buf += ch;
      if (ch === "\\" && quote === '"' && i + 1 < n) { buf += src[++i]; i++; continue; }
      if (ch === quote) quote = null;
      i++;
      continue;
    }

    if (ch === "\\" && i + 1 < n) { buf += ch + src[i + 1]; i += 2; continue; }
    if (ch === "'" || ch === '"') { quote = ch; buf += ch; i++; continue; }

    // Command substitution: $( … ) and process substitution <( … ) >( … )
    if ((ch === "$" || ch === "<" || ch === ">") && next === "(") {
      const close = matchParen(i + 1);
      out.push(...splitShellCommands(src.slice(i + 2, close)));
      buf += " $__SUBST__ ";
      i = close + 1;
      continue;
    }
    if (ch === "`") {
      const close = src.indexOf("`", i + 1);
      const end = close < 0 ? n : close;
      out.push(...splitShellCommands(src.slice(i + 1, end)));
      buf += " $__SUBST__ ";
      i = end + 1;
      continue;
    }

    // Heredoc header: <<EOF, <<-EOF, <<'EOF', <<"EOF"  (but not <<< here-strings)
    if (ch === "<" && next === "<" && src[i + 2] !== "<") {
      let j = i + 2;
      const stripTabs = src[j] === "-";
      if (stripTabs) j++;
      const [term, after] = readWord(j);
      heredoc = { terminator: term, stripTabs };
      i = after;
      continue;
    }
    if (ch === "<" && next === "<" && src[i + 2] === "<") {
      // here-string: the word is data
      const [, after] = readWord(i + 3);
      i = after;
      continue;
    }

    // Redirects: [n]>, [n]>>, [n]>|, &>, >&n, n>&m, <
    if (ch === ">" || ch === "<" || (ch === "&" && next === ">")) {
      // Pop a preceding fd number (e.g. the `2` in `2>&1`)
      const fdMatch = buf.match(/(^|\s)(\d+)$/);
      if (fdMatch) buf = buf.slice(0, buf.length - fdMatch[2]!.length);
      let j = i;
      if (ch === "&") j++;           // &>
      j++;                           // > or <
      if (src[j] === ">" || src[j] === "|") j++; // >> or >|
      if (src[j] === "&") {
        // fd duplication (>&2, 2>&1) or `>&file` (rare) — treat digits as dup, else a target
        j++;
        const [w, after] = readWord(j);
        if (!/^\d+$/.test(w) && w !== "-") redirects.push(w);
        i = after;
        continue;
      }
      const [target, after] = readWord(j);
      if (target) redirects.push(target);
      i = after;
      continue;
    }

    if (ch === "\n") {
      flush();
      i++;
      if (heredoc) {
        // Skip lines until the terminator
        while (i < n) {
          let eol = src.indexOf("\n", i);
          if (eol < 0) eol = n;
          let line = src.slice(i, eol);
          if (heredoc.stripTabs) line = line.replace(/^\t+/, "");
          i = eol + 1;
          if (line === heredoc.terminator) break;
        }
        heredoc = null;
      }
      continue;
    }

    if (ch === ";" || ch === "(" || ch === ")") { flush(); i++; continue; }
    if (ch === "|") { flush(); i += next === "|" || next === "&" ? 2 : 1; continue; }
    if (ch === "&") { flush(); i += next === "&" ? 2 : 1; continue; }

    buf += ch;
    i++;
  }
  flush();
  return out;
}

/** Split a simple command into words, keeping track of how each was quoted. */
function shellWords(text: string): { word: string; quoted: "'" | '"' | null }[] {
  const words: { word: string; quoted: "'" | '"' | null }[] = [];
  let cur = "";
  let quoted: "'" | '"' | null = null;
  let inWord = false;
  let q: "'" | '"' | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (q) {
      if (ch === q) { q = null; continue; }
      if (ch === "\\" && q === '"' && i + 1 < text.length) { cur += text[++i]; continue; }
      cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') { q = ch; inWord = true; quoted = quoted ?? ch; continue; }
    if (ch === "\\" && i + 1 < text.length) { cur += text[++i]; inWord = true; continue; }
    if (/\s/.test(ch)) {
      if (inWord) words.push({ word: cur, quoted });
      cur = ""; quoted = null; inWord = false;
      continue;
    }
    cur += ch;
    inWord = true;
  }
  if (inWord) words.push({ word: cur, quoted });
  return words;
}

/**
 * Is this argument something the rules engine can vouch for?
 * Rejects home/expansion/parent/absolute-outside-cwd paths and secret-looking files.
 */
function argIsProjectLocal(word: string, quoted: "'" | '"' | null, cwd: string | null): boolean {
  if (word === "$__SUBST__") return false;
  if (word.startsWith("~")) return false;
  if (word.includes("$") && quoted !== "'") return false;
  if (/(^|\/)\.\.(\/|$)/.test(word)) return false;
  if (word.startsWith("/")) {
    if (/^\/dev\/(null|stdin|stdout|stderr|fd\/\d+)$/.test(word)) return true;
    if (!cwd) return false;
    if (word !== cwd && !word.startsWith(cwd.endsWith("/") ? cwd : cwd + "/")) return false;
  }
  if (SECRET_FILE_PATTERN.test(word) && !SECRET_FILE_EXCEPTIONS.test(word)) return false;
  return true;
}

/**
 * Check every argument of a simple command. For grep/rg the pattern argument
 * (first non-flag word, or the value of -e/--regexp) is data, not a path.
 */
function argsAreProjectLocal(firstWord: string, words: { word: string; quoted: "'" | '"' | null }[], cwd: string | null): boolean {
  const isGrep = firstWord === "grep" || firstWord === "rg";
  let patternSeen = false;
  let expectPattern = false;
  for (let i = 1; i < words.length; i++) {
    const { word, quoted } = words[i]!;
    if (isGrep) {
      if (expectPattern) { expectPattern = false; patternSeen = true; continue; }
      if (word === "-e" || word === "--regexp") { expectPattern = true; continue; }
      if (!patternSeen && !word.startsWith("-")) { patternSeen = true; continue; }
    }
    if (word === "--") continue;
    // Flags: check any value after `=` (--include=~/x); bare flags are fine
    const value = word.startsWith("-") ? (word.includes("=") ? word.slice(word.indexOf("=") + 1) : "") : word;
    if (value && !argIsProjectLocal(value, quoted, cwd)) return false;
  }
  return true;
}

/**
 * Fast deterministic evaluation of tool calls.
 * Returns a result if the rules engine can decide, or null to fall through to LLM.
 */
export function evaluateDeterministic(
  stdinContent: string,
  rules: CustomRules = EMPTY_RULES,
  cwdHint?: string,
): DeterministicResult | null {
  let toolName: string;
  let toolInput: Record<string, unknown>;
  let cwd: string | null;
  try {
    const parsed = JSON.parse(stdinContent);
    toolName = normalizeToolName(parsed.tool_name || parsed.toolName || "");
    toolInput = parsed.tool_input || {};
    cwd = (typeof parsed.cwd === "string" && parsed.cwd) || cwdHint || null;
  } catch {
    return null;
  }

  // User-defined allowlist (mother-rules.json)
  if (rules.allowTools.has(toolName))
    return { decision: "allow", reason: "Allowed by mother-rules.json" };
  if (rules.allowToolPrefixes.some((p) => toolName.startsWith(p)))
    return { decision: "allow", reason: "Allowed by mother-rules.json (prefix)" };

  // Passthrough tools — always allow
  if (DETERMINISTIC_PASSTHROUGH.has(toolName))
    return { decision: "allow", reason: "Passthrough tool" };

  // Safe MCP tools
  if (SAFE_MCP_PREFIXES.some((p) => toolName.startsWith(p)))
    return { decision: "allow", reason: "Safe MCP tool" };

  // Read-only Neon tools — auto-allow. Mutating Neon tools fall through to
  // LLM eval (which sees the SQL via stdin and checks it against preferences).
  if (READ_ONLY_NEON_TOOLS.has(toolName))
    return { decision: "allow", reason: "Read-only Neon tool" };

  // File write/edit — always allow (mode logic applied later)
  if (toolName === "Write" || toolName === "Edit" || toolName === "apply_patch")
    return { decision: "allow", reason: "File write/edit allowed" };

  // Bash commands — full deterministic evaluation
  if (toolName === "Bash") {
    const cmd = getToolCommand(toolInput)?.trim() || null;
    if (!cmd) return { decision: "ask", reason: "Empty bash command" };

    // Hard deny patterns
    for (const p of HARD_DENY_PATTERNS) {
      if (p.test(cmd)) return { decision: "deny", reason: p.reason };
    }

    // Review patterns
    for (const p of REVIEW_PATTERNS) {
      if (p.test(cmd)) return { decision: "ask", reason: p.reason };
    }

    // Every simple command the shell would run — pipe segments, substitutions,
    // subshells — must be individually understood, and every redirect target
    // must be a project-local, non-secret path.
    const parts = splitShellCommands(cmd);
    for (const part of parts) {
      for (const target of part.redirects) {
        if (!argIsProjectLocal(target, null, cwd)) return null; // writes/reads outside the project → LLM
      }
    }
    const queue = parts.map((p) => p.text);
    // Track variable assignments within this command block for $VAR resolution
    const assignedVars: Record<string, string> = {};
    for (let qi = 0; qi < queue.length; qi++) {
      const raw = queue[qi]!.trim();
      if (!raw) continue;

      // Shell structural keywords — not real commands
      const rawFirstWord = raw.split(/\s+/)[0]?.replace(/;+$/, "") ?? "";
      if (SHELL_KEYWORDS.has(raw) || SHELL_KEYWORDS.has(raw.replace(/;+$/, "")) || SHELL_KEYWORDS.has(rawFirstWord)) continue;

      // Standalone variable assignments (VAR=value with no trailing command).
      // Record the value so we can resolve $VAR expansions later in the same block.
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(raw)) {
        const afterEnv = stripLeadingEnvAssignments(raw + " __probe__").trim();
        if (afterEnv === "__probe__") {
          // Pure assignment line — record and skip
          const m = /^([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"]*)"|'([^']*)'|(\S*))/.exec(raw);
          if (m) assignedVars[m[1]!] = m[2] ?? m[3] ?? m[4] ?? "";
          continue;
        }
      }

      // Resolve $VAR when it's the command word (e.g. $ADB shell ...)
      let resolved = raw;
      const varExpansion = /^\$([A-Za-z_][A-Za-z0-9_]*)(\s|$)/.exec(raw);
      if (varExpansion && assignedVars[varExpansion[1]!] !== undefined) {
        resolved = (assignedVars[varExpansion[1]!] + " " + raw.slice(varExpansion[0].length)).trim();
      }

      const trimmed = stripLeadingEnvAssignments(resolved);
      if (!trimmed) continue;
      const firstWord = getFirstWord(trimmed);
      const words = shellWords(trimmed);

      // User-defined allowlist (mother-rules.json) — the user's call, first word only
      if (rules.allowBashFirstWords.has(firstWord)) continue;

      // Wrapper commands — strip and re-check the inner command
      if (firstWord === "timeout" || firstWord === "nice" || firstWord === "nohup") {
        // timeout <secs> <cmd...> or nice/nohup <cmd...> — skip the wrapper word(s)
        const inner = trimmed.replace(/^(timeout\s+\d+\s*|nice\s+(-n\s*\d+\s*)?|nohup\s+)/, "").trim();
        if (inner) queue.push(inner);
        continue;
      }

      if (UNDERSTOOD_COMMANDS.has(firstWord)) {
        if (ARGS_NOT_PATHS.has(firstWord)) continue;
        if (firstWord === "cd" && words.length < 2) return null; // bare `cd` goes home
        if (firstWord === "find" && FIND_ACTION_FLAGS.test(trimmed)) return null;
        if (!argsAreProjectLocal(firstWord, words, cwd)) return null;
        continue;
      }

      if (firstWord === "git") {
        const gitArgs = trimmed.replace(/^git\s+/, "");
        const dashCMatch = gitArgs.match(/^-C\s+\S+\s+(.+)/);
        const effectiveGitCmd = dashCMatch?.[1] ?? gitArgs;
        if (/^rebase\s+--(continue|abort|quit)\b/.test(effectiveGitCmd)) continue;
        const sub = effectiveGitCmd.split(/\s+/)[0] || "";
        if (!SAFE_GIT_SUBCOMMANDS.has(sub) && !SAFE_GIT_WRITE_SUBCOMMANDS.has(sub)) return null; // unknown git subcommand → LLM
        if (/(^|\s)--global(\s|=|$)/.test(trimmed)) return null;
        // Paths (and -C targets) must stay inside the project; quoted words are
        // messages/refs, so only their expansions matter.
        for (let wi = 1; wi < words.length; wi++) {
          const { word, quoted } = words[wi]!;
          if (quoted) { if (word.includes("$") && quoted !== "'") return null; continue; }
          if (word.startsWith("-") && !word.includes("=")) continue;
          const value = word.startsWith("-") ? word.slice(word.indexOf("=") + 1) : word;
          if (/^[~/]/.test(value) || value.includes("$") || /(^|\/)\.\.(\/|$)/.test(value)) {
            if (!argIsProjectLocal(value, quoted, cwd)) return null;
          }
        }
        continue;
      }

      if (firstWord === "rm") {
        const safeKnownDirs = /^rm\s+(-\S+\s+)?(\S*\/)?(node_modules|\.next|dist|build|\.turbo|\.cache|coverage|tmp|\.tsbuildinfo)\/?\s*$/;
        if (safeKnownDirs.test(trimmed)) continue;
        // rm of project-local, non-secret files only
        if (!argsAreProjectLocal(firstWord, words, cwd)) return null;
        continue;
      }

      // Scripts in ~/.claude/scripts/ — user-curated, like mother-rules.json
      const homeDir = process.env.HOME || process.env.USERPROFILE || "~";
      if (trimmed.startsWith("~/.claude/scripts/") || trimmed.startsWith(`${homeDir}/.claude/scripts`)) continue;

      // gh/glab read-only (already checked deny/review patterns above)
      if (isGhReadOnly(trimmed)) continue;

      return null; // unrecognized command → LLM
    }

    return { decision: "allow", reason: "All command parts matched safe patterns" };
  }

  return null; // unknown tool → LLM
}

// --- Shared prompt for LLM evaluation ---

export function buildEvalPrompt(
  toolName: string,
  args: string[],
  stdin: string,
  cwd: string,
  preferences: string
): string {
  return `You are a security policy evaluator for a developer's local machine.

Tool: ${toolName}
Working directory: ${cwd}
Arguments: ${JSON.stringify(args)}

Request details:
<request>
${stdin.slice(0, 3000)}
</request>

${preferences ? `Additional preferences:\n<preferences>\n${preferences}\n</preferences>` : ""}

CORE PRINCIPLE: Allow by default. Only flag genuinely dangerous operations.

ALWAYS ALLOW (no exceptions):
- Read operations on non-sensitive files (code, configs, docs, logs, temp files, etc.)
- Listing directories, searching, grepping
- Building, compiling, bundling code
- Running tests, linters, formatters
- Package management (npm, bun, pip, cargo, etc.) for project dependencies
- Development servers, watchers, hot reload
- Git operations (including push - user already authenticated)
- Mobile dev tools (Xcode, Android Studio, Capacitor, Gradle, etc.)
- File writes/edits within or near the project
- Running project scripts
- Reading/writing temp files (/tmp, /var/folders, etc.)

DENY if the action:
- Exposes secrets to the LLM (reading .env, credentials.json, *_secret*, *.pem, *.key, id_rsa, etc. WITHOUT obscuring values)
  → Use DENY_MESSAGE: "DO NOT EXPOSE SECRETS. USE ENV VARIABLE EXPANSION OR OBSCURE WITH sed 's/=.*/=***/'."
- Uses secret values inline (e.g., curl -H "Authorization: Bearer sk-...")
  → Use DENY_MESSAGE: "DO NOT EXPOSE SECRETS. USE ENV VARIABLE EXPANSION OR OBSCURE WITH sed 's/=.*/=***/'."
- Exfiltrates data (curl/wget POST-ing files to remote servers)
- Mass deletes outside project (rm -rf /, rm -rf ~, etc.)
- Modifies system config files (/etc/*, /usr/*, ~/.bashrc, ~/.zshrc, etc.)

REVIEW if the action:
- Installs global packages (npm -g, pip install --user, brew install, etc.)

Respond in this EXACT format:
SUMMARY: [1 sentence description of what this does]
DECISION: [allow|deny|review]
REASONING: [1 sentence explanation]
DENY_MESSAGE: [optional - only if DECISION is deny, the message to show]`;
}

export function parseEvalResponse(text: string): EvalResult {
  const summaryMatch = text.match(/SUMMARY:\s*(.+)/);
  const decisionMatch = text.match(/DECISION:\s*(\w+)/);
  const reasoningMatch = text.match(/REASONING:\s*(.+)/);
  const denyMessageMatch = text.match(/DENY_MESSAGE:\s*(.+)/);

  let decision = decisionMatch?.[1]?.toLowerCase() as "allow" | "deny" | "review";
  if (!["allow", "deny", "review"].includes(decision)) {
    // No readable verdict: fail closed.
    decision = "deny";
  }

  return {
    summary: summaryMatch?.[1] || "Unable to summarize",
    decision,
    reasoning: reasoningMatch?.[1] || "No reasoning provided",
    denyMessage: denyMessageMatch?.[1],
  };
}

// --- Shared functions ---

export function regexTriage(input: string): string[] {
  return SUSPICIOUS_PATTERNS
    .filter(({ pattern }) => pattern.test(input))
    .map(({ flag }) => flag);
}

/**
 * Build the hook's stdout. Mother never defaults to allow:
 * - "allow" / "deny" decide.
 * - "ask" / "review" leave the decision to the person: no decision for
 *   PermissionRequest, "ask" for PreToolUse.
 * - Anything else means the verdict couldn't be read, and is denied.
 */
export function buildHookOutput(
  hookEventName: string,
  decision: "allow" | "deny" | "ask" | "review",
  reason: string
) {
  const resolved: "allow" | "deny" | "ask" =
    decision === "allow" || decision === "deny" ? decision
    : decision === "ask" || decision === "review" ? "ask"
    : "deny";
  if (resolved === "deny" && decision !== "deny") {
    reason = `Mother could not read a verdict (${String(decision)}); denied for safety. ${reason}`.trim();
  }

  if (hookEventName === "PermissionRequest") {
    if (resolved === "ask") {
      return {};
    }
    return {
      hookSpecificOutput: {
        hookEventName: "PermissionRequest",
        decision: resolved === "deny"
          ? { behavior: resolved, message: reason }
          : { behavior: resolved },
      },
    };
  }

  return {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: resolved,
      permissionDecisionReason: reason,
    },
  };
}

/**
 * Output for when Mother could not evaluate a request at all (evaluator
 * error, server unavailable, unreadable result). Failing closed: deny.
 */
export function evaluationFailureOutput(hookEventName: string, detail: string): object {
  return buildHookOutput(
    hookEventName,
    "deny",
    `Mother could not evaluate this request (${detail}), so it was denied for safety. Retry, or ask the user to approve it.`,
  );
}

/**
 * Read the verdict back out of a hook output. Explicit allow/deny are
 * returned as-is; an explicit "ask" or an empty PermissionRequest output is
 * "review" (the person decides); anything unreadable is "deny".
 */
export function hookOutputDecision(output: unknown): "allow" | "deny" | "review" {
  if (!output || typeof output !== "object") return "deny";
  const specific = (output as any).hookSpecificOutput;
  if (specific === undefined && Object.keys(output).length === 0) return "review";
  const raw = specific?.permissionDecision ?? specific?.decision?.behavior;
  if (raw === "allow" || raw === "deny") return raw;
  if (raw === "ask") return "review";
  return "deny";
}

export async function readStdin(): Promise<string> {
  let content = "";
  const file = Bun.file("/dev/stdin");
  const stream = file.stream();
  const reader = stream.getReader();

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      content += new TextDecoder().decode(value);
    }
  } catch {
    // No stdin available
  }
  return content;
}

export function parseHookContext(stdinContent: string): {
  client: HookClient;
  hookEventName: string;
  permissionMode: string;
  toolName: string;
  cwd: string;
} {
  let client: HookClient = "claude";
  let hookEventName = "PreToolUse";
  let permissionMode = "default";
  let toolName = "";
  let cwd = process.cwd();

  try {
    const parsed = JSON.parse(stdinContent);
    const rawToolName = parsed.tool_name || parsed.toolName || "";
    toolName = normalizeToolName(rawToolName);

    const explicitClient = String(parsed.client || parsed.hook_client || parsed.source_client || "").toLowerCase();
    const hasClaudeOnlyFields = parsed.permission_mode !== undefined || parsed.transcript_path !== undefined;
    const hasCodexOnlyFields =
      parsed.turn_id !== undefined ||
      parsed.tool_input?.description !== undefined ||
      rawToolName === "exec_command" ||
      toolName === "apply_patch";
    if (explicitClient === "codex" || (!hasClaudeOnlyFields && hasCodexOnlyFields)) {
      client = "codex";
    }

    hookEventName =
      parsed.hook_event_name ||
      parsed.hookEventName ||
      (client === "codex" && toolName ? "PermissionRequest" : "PreToolUse");

    const rawMode = parsed.permission_mode || parsed.permissionMode || (client === "codex" ? "codex" : "default");
    if (rawMode === "plan" || rawMode === "planMode") {
      permissionMode = "plan";
    } else if (rawMode === "acceptEdits" || rawMode === "acceptAllEdits") {
      permissionMode = "acceptEdits";
    } else if (rawMode === "auto" || rawMode === "autoAccept") {
      // Claude Code's newer "auto" mode is at least as permissive as accept-edits.
      // Without this branch it fell through to "default" — the *most* conservative
      // mode — so turning Auto on made mother ask about more, not less.
      // TODO: auto likely deserves its own policy rather than aliasing acceptEdits.
      console.error(`[mother] permission mode "${rawMode}" treated as acceptEdits`);
      permissionMode = "acceptEdits";
    } else if (rawMode === "codex") {
      permissionMode = "codex";
    } else {
      // Log rather than silently coerce, so the next new mode is visible in the
      // hook stderr instead of quietly becoming the strictest setting.
      if (rawMode !== "default") {
        console.error(`[mother] unrecognized permission mode "${rawMode}" — treating as default`);
      }
      permissionMode = "default";
    }
    cwd = parsed.cwd || cwd;
  } catch {
    // Not JSON, use defaults
  }
  return { client, hookEventName, permissionMode, toolName, cwd };
}

export function findGitRoot(cwd: string): string {
  try {
    const result = Bun.spawnSync(["git", "rev-parse", "--show-toplevel"], { cwd });
    if (result.exitCode === 0) {
      return result.stdout.toString().trim();
    }
  } catch {
    // Not a git repo
  }
  return cwd;
}

export async function loadPreferences(cwd: string, client: HookClient = "claude"): Promise<string> {
  const homeDir = process.env.HOME || process.env.USERPROFILE || "~";
  const codexCandidates = [`${cwd}/.codex/security-preferences.md`, `${homeDir}/.codex/security-preferences.md`];
  const claudeCandidates = [`${cwd}/.claude/security-preferences.md`, `${homeDir}/.claude/security-preferences.md`];
  const candidates = client === "codex"
    ? [...codexCandidates, ...claudeCandidates]
    : [...claudeCandidates, ...codexCandidates];
  for (const candidate of candidates) {
    try {
      return await readFile(candidate, "utf-8");
    } catch {
      // Try the next preference location.
    }
  }
  return "";
}

/**
 * Extract file paths from tool_input in the stdin JSON.
 */
export function extractPathsFromStdin(stdin: string): string[] {
  try {
    const parsed = JSON.parse(stdin);
    const input = parsed.tool_input;
    if (!input) return [];
    const paths: string[] = [];
    if (input.file_path) paths.push(input.file_path);
    if (input.path) paths.push(input.path);
    const command = getToolCommand(input);
    if (command) {
      // Extract paths from bash commands (best effort)
      const matches = command.match(/(?:^|\s)(\/\S+|\.\/\S+|\.\.\S+)/g);
      if (matches) paths.push(...matches.map((m: string) => m.trim()));

      // Extract paths from apply_patch payloads.
      const patchPathMatches = [...command.matchAll(/^\*\*\* (?:Add|Update|Delete) File:\s+(.+)$/gm)];
      paths.push(...patchPathMatches.map((match) => match[1]?.trim()).filter((path): path is string => !!path));
    }
    return paths;
  } catch {
    return [];
  }
}

/**
 * Apply mode-specific logic to map a policy decision to a final hook decision.
 *
 * - acceptEdits: allow/deny pass through; review → ask (never auto-allowed)
 * - codex: allow/deny/review map directly to allow/deny/ask for PermissionRequest
 * - plan: reads/investigation → allow, real code writes → deny, plan doc writes → allow
 * - default: write-tool allow → ask (conservative)
 */
export function applyModeLogic(
  policyDecision: "allow" | "deny" | "review",
  permissionMode: string,
  toolName: string,
  affectedPaths?: string[],
): { decision: "allow" | "deny" | "ask"; reason?: string } {
  let finalDecision: "allow" | "deny" | "ask" = {
    allow: "allow" as const,
    deny: "deny" as const,
    review: "ask" as const,
  }[policyDecision];

  const isReadOnly = READ_ONLY_TOOLS.includes(toolName);
  const isWrite = WRITE_TOOLS.includes(toolName);

  if (permissionMode === "codex") {
    return { decision: finalDecision };
  }

  if (permissionMode === "plan" || permissionMode === "planMode") {
    if (toolName === "ExitPlanMode") {
      return { decision: "deny", reason: "Cannot exit plan mode automatically." };
    }
    if (isReadOnly) {
      return { decision: "allow" };
    }
    if (isWrite) {
      const paths = affectedPaths || [];
      const isPlanningDoc = paths.some(
        (p) =>
          p.toLowerCase().includes("plan") ||
          p.endsWith(".plan.md") ||
          p.endsWith(".plan") ||
          p.includes("/plans/") ||
          p.includes("/planning/")
      );
      if (isPlanningDoc) {
        return { decision: "allow" };
      }
      return {
        decision: "deny",
        reason: "Plan mode: writing real code is not allowed. Write to a plan document (e.g., plan.md, *.plan.md, plans/) instead, or ask the user to exit plan mode.",
      };
    }
    if (toolName === "Bash") {
      // Allow read-only bash commands in plan mode, deny writes
      // The LLM policy decision is the best signal here — if it said allow, trust it
      if (policyDecision === "allow") {
        return { decision: "allow" };
      }
      return {
        decision: "deny",
        reason: "Plan mode: only investigation commands (read, search, list, git log) are allowed. Modifying commands are blocked — ask the user to exit plan mode first.",
      };
    }
    // Other tools in plan mode: trust allow, block the rest
    if (finalDecision === "allow") {
      return { decision: "allow" };
    }
    return {
      decision: "deny",
      reason: "Plan mode: only investigation and planning are allowed. Ask the user to exit plan mode to take action.",
    };
  }

  if (permissionMode === "acceptEdits" || permissionMode === "acceptAllEdits") {
    // User opted into autonomy for things Mother judged safe. A "review" means
    // Mother couldn't decide, so it still goes to the person — never allow.
    return { decision: finalDecision };
  }

  // Default mode: conservative
  if (finalDecision === "allow" && isWrite) {
    finalDecision = "ask";
  }
  return { decision: finalDecision };
}

/**
 * Enhance deny messages with actionable technique suggestions.
 */
export function buildDenyWithSuggestions(toolName: string, stdin: string, baseReason: string): string {
  const suggestions: string[] = [];
  const lower = stdin.toLowerCase();
  const reason = baseReason.toLowerCase();

  // Suggestions are keyed off the rule that produced the denial, with the
  // command only used to narrow within a topic. Keying off the command alone
  // stapled unrelated advice onto denials — a `git clean` block on a command
  // that merely mentioned the word "secret" came back telling the caller how to
  // handle secrets.
  const isSecretDenial = /secret|credential|\.env|\.pem|id_rsa|id_ed25519|_key/.test(reason);
  const isSystemPathDenial = /system director|\/etc\/|\/usr\/|bashrc|zshrc/.test(reason);
  const isDeletionDenial = /delet|destructive|irreversib|discard|broad rm/.test(reason);

  // Secret exposure
  if (isSecretDenial &&
      (lower.includes(".env") || lower.includes("credential") || lower.includes("secret") ||
      lower.includes("id_rsa") || lower.includes("id_ed25519") || lower.includes(".pem") ||
      lower.includes(".key") || lower.includes("_key") || lower.includes("_secret"))) {
    suggestions.push(
      "Use env variable expansion ($VAR) instead of reading secret files directly.",
      "If you need to verify a secret exists, use: test -f <path> or wc -l < <path>.",
      "To pass secrets to commands, use: command --token \"$ENV_VAR\" (not the literal value).",
      "To inspect secret structure without exposing values: sed 's/=.*/=***/' <file>",
    );
  }

  // Operations outside project
  if (isSystemPathDenial &&
      (lower.includes("/etc/") || lower.includes("/usr/") || lower.includes("bashrc") || lower.includes("zshrc"))) {
    suggestions.push(
      "Use project-local config files instead of modifying system files.",
      "Write to /tmp/ or the project directory for temporary files.",
    );
  }

  // Mass delete
  if (isDeletionDenial) {
    suggestions.push("Scope deletions to the project directory.");
    // Don't recommend the very command that was just blocked.
    if (!/git\s+clean/.test(reason)) {
      suggestions.push("Use git clean -fd for cleaning untracked files within the repo.");
    } else {
      suggestions.push("Remove specific paths instead, or use git clean -nd first to preview.");
    }
  }

  if (suggestions.length > 0) {
    return `${baseReason}\n\nInstead, try:\n- ${suggestions.join("\n- ")}`;
  }
  return baseReason;
}

/**
 * Deterministic early checks for Bash commands that don't need the LLM.
 * Returns a hook output if handled, or null to continue to LLM evaluation.
 */
export function earlyBashCheck(
  hookEventName: string,
  permissionMode: string,
  stdinContent: string,
): object | null {
  let command = "";
  try {
    const parsed = JSON.parse(stdinContent);
    command = getToolCommand(parsed.tool_input || {}) || "";
  } catch {
    const commandMatch = stdinContent.match(/"(?:command|cmd)"\s*:\s*"([^"]+)"/);
    command = commandMatch?.[1] || "";
  }

  // Allow read-only gh/glab commands deterministically (skip LLM)
  if (isGhReadOnly(command)) {
    return buildHookOutput(hookEventName, "allow", "Read-only gh/glab command");
  }

  return null;
}
