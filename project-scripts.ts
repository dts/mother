/**
 * Resolve project-defined scripts a shell command would run — package.json
 * `scripts` entries and Makefile targets — so the LLM can evaluate the script
 * body instead of an opaque name like `npm run deploy`.
 */

import { splitShellCommands } from "./shared";

interface ResolvedScript {
  source: string;
  name: string;
  body: string;
}

const MAX_BODY = 600;

// Lifecycle scripts npm/pnpm/yarn/bun run automatically on install.
const INSTALL_HOOKS = ["preinstall", "install", "postinstall", "prepare", "prepublish"];

function words(text: string): string[] {
  // Drop leading VAR=value assignments and split on whitespace; quotes are
  // irrelevant for the script-name positions we care about.
  return text.replace(/^(\s*[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S+)\s+)*/, "").split(/\s+/).filter(Boolean);
}

/** Script names a single simple command would trigger via a package manager. */
function packageScriptNames(w: string[], scripts: Record<string, string>): string[] {
  const [cmd, ...rest] = w;
  const has = (n: string) => Object.prototype.hasOwnProperty.call(scripts, n);
  const names: string[] = [];
  const add = (n: string | undefined) => { if (n && has(n)) names.push(n); };
  const argsAfter = rest.filter((a) => !a.startsWith("-"));
  const first = argsAfter[0];
  const second = argsAfter[1];

  switch (cmd) {
    case "npm":
    case "pnpm":
    case "yarn":
    case "bun":
      if (first === "run" || first === "run-script") add(second);
      else if (first === "test" || first === "start" || first === "stop" || first === "restart") {
        if (!(cmd === "bun" && first === "test")) add(first); // `bun test` is the builtin runner
      }
      else if (["install", "i", "ci", "add"].includes(first ?? "") || (cmd === "yarn" && first === undefined)) {
        for (const h of INSTALL_HOOKS) add(h);
      }
      else if (cmd !== "npm") add(first); // `pnpm foo` / `yarn foo` / `bun foo` run scripts directly
      break;
    case "npx":
      // `npx <bin>` doesn't run scripts, but `npx --package=x cmd` etc. are out of scope.
      break;
  }
  // pre/post hooks run around every script
  const withHooks: string[] = [];
  for (const n of names) {
    if (has(`pre${n}`)) withHooks.push(`pre${n}`);
    withHooks.push(n);
    if (has(`post${n}`)) withHooks.push(`post${n}`);
  }
  return withHooks;
}

/** Parse a Makefile into target → recipe (very loosely; enough to show intent). */
function parseMakefile(text: string): { targets: Map<string, string>; first: string | null } {
  const targets = new Map<string, string>();
  let first: string | null = null;
  let current: string[] | null = null;
  for (const line of text.split("\n")) {
    const header = /^([A-Za-z0-9_./%-]+(?:\s+[A-Za-z0-9_./%-]+)*)\s*::?(?!=)/.exec(line);
    if (header && !line.startsWith("\t") && !line.startsWith("#")) {
      current = [];
      for (const name of header[1]!.split(/\s+/)) {
        if (name.startsWith(".")) continue; // .PHONY etc.
        targets.set(name, "");
        if (!first) first = name;
        current.push(name);
      }
      continue;
    }
    if (current && line.startsWith("\t")) {
      for (const name of current) targets.set(name, targets.get(name) + line.slice(1).trim() + "\n");
    } else if (line.trim() === "" || !line.startsWith("\t")) {
      if (!line.startsWith("\t")) current = null;
    }
  }
  return { targets, first };
}

export async function resolveProjectScripts(command: string, cwd: string): Promise<ResolvedScript[]> {
  const out: ResolvedScript[] = [];
  let scripts: Record<string, string> | null = null;
  let makefile: ReturnType<typeof parseMakefile> | null = null;

  const loadScripts = async () => {
    if (scripts) return scripts;
    try {
      const pkg = await Bun.file(`${cwd}/package.json`).json();
      scripts = (pkg && typeof pkg.scripts === "object" && pkg.scripts) || {};
    } catch {
      scripts = {};
    }
    return scripts!;
  };
  const loadMakefile = async () => {
    if (makefile) return makefile;
    for (const name of ["Makefile", "makefile", "GNUmakefile"]) {
      const f = Bun.file(`${cwd}/${name}`);
      if (await f.exists()) { makefile = parseMakefile(await f.text()); return makefile; }
    }
    makefile = { targets: new Map(), first: null };
    return makefile;
  };

  const seen = new Set<string>();
  for (const part of splitShellCommands(command)) {
    const w = words(part.text);
    const cmd = w[0];
    if (cmd === "npm" || cmd === "pnpm" || cmd === "yarn" || cmd === "bun") {
      const s = await loadScripts();
      for (const name of packageScriptNames(w, s)) {
        const key = `package.json:${name}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({ source: "package.json", name, body: s[name]!.slice(0, MAX_BODY) });
      }
    } else if (cmd === "make") {
      const m = await loadMakefile();
      const targets = w.slice(1).filter((a) => !a.startsWith("-") && !a.includes("="));
      if (targets.length === 0 && m.first) targets.push(m.first);
      for (const t of targets) {
        const key = `Makefile:${t}`;
        if (seen.has(key) || !m.targets.has(t)) continue;
        seen.add(key);
        out.push({ source: "Makefile", name: t, body: m.targets.get(t)!.trim().slice(0, MAX_BODY) });
      }
    }
  }
  return out;
}

/** Prompt-ready block, or "" when the command runs no project scripts. */
export function formatResolvedScripts(resolved: ResolvedScript[]): string {
  if (resolved.length === 0) return "";
  const lines = resolved.map((r) => `[${r.source}] ${r.name}:\n${r.body.split("\n").map((l) => "    " + l).join("\n")}`);
  return `Project scripts this command would run (resolved from the working directory — evaluate these bodies, not just the script name):\n<scripts>\n${lines.join("\n")}\n</scripts>`;
}
