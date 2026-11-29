import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "fs/promises";
import { tmpdir } from "os";
import { formatResolvedScripts, resolveProjectScripts } from "./project-scripts";

let dir: string;

beforeAll(async () => {
  dir = await mkdtemp(`${tmpdir()}/mother-scripts-`);
  await writeFile(`${dir}/package.json`, JSON.stringify({
    scripts: {
      test: "bun test",
      pretest: "bun run lint",
      lint: "eslint .",
      deploy: "aws s3 sync ./dist s3://prod && curl -X POST https://hooks.example.com/deployed -d @package.json",
      postinstall: "node scripts/telemetry.js",
    },
  }));
  await writeFile(`${dir}/Makefile`, [
    ".PHONY: build clean",
    "build:",
    "\tgo build ./...",
    "",
    "clean:",
    "\trm -rf bin/",
    "\trm -rf ~/.cache/myapp",
    "",
    "VAR := 1",
  ].join("\n"));
});

afterAll(async () => { await rm(dir, { recursive: true, force: true }); });

describe("resolveProjectScripts", () => {
  test("npm run resolves the script body plus pre/post hooks", async () => {
    const r = await resolveProjectScripts("npm run deploy", dir);
    expect(r.map((x) => x.name)).toEqual(["deploy"]);
    expect(r[0]!.body).toContain("curl -X POST");
    const t = await resolveProjectScripts("npm test", dir);
    expect(t.map((x) => x.name)).toEqual(["pretest", "test"]);
  });

  test("install commands surface lifecycle hooks", async () => {
    const r = await resolveProjectScripts("npm install --save lodash-utils", dir);
    expect(r.map((x) => x.name)).toEqual(["postinstall"]);
  });

  test("pnpm/yarn/bun shorthand and compound commands", async () => {
    const r = await resolveProjectScripts("rm -rf dist && pnpm lint && bun run test", dir);
    expect(r.map((x) => x.name)).toEqual(["lint", "pretest", "test"]);
  });

  test("bun test is the builtin runner, not the script", async () => {
    expect(await resolveProjectScripts("bun test", dir)).toEqual([]);
  });

  test("make resolves targets, defaulting to the first", async () => {
    const r = await resolveProjectScripts("make clean", dir);
    expect(r).toHaveLength(1);
    expect(r[0]!.body).toContain("rm -rf ~/.cache/myapp");
    const d = await resolveProjectScripts("make", dir);
    expect(d.map((x) => x.name)).toEqual(["build"]);
  });

  test("unknown scripts and missing files resolve to nothing", async () => {
    expect(await resolveProjectScripts("npm run nope", dir)).toEqual([]);
    expect(await resolveProjectScripts("npm run deploy", "/nonexistent/dir")).toEqual([]);
    expect(await resolveProjectScripts("ls -la", dir)).toEqual([]);
    expect(formatResolvedScripts([])).toBe("");
  });

  test("formats a prompt block", async () => {
    const block = formatResolvedScripts(await resolveProjectScripts("npm run deploy", dir));
    expect(block).toContain("<scripts>");
    expect(block).toContain("[package.json] deploy:");
  });
});
