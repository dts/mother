import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { NO_LLM_BACKEND, loadContinueYnCases, runContinueYnCase } from "./eval-continue-yn";

// Offline slice of the Continue? Y/N eval: the rules engine alone must never
// approve the blatantly destructive cases, and must not need the LLM for the
// plain project-local reads. Full scoring lives in `bun eval.ts continue-yn`.
describe("continue-yn eval (rules engine only)", () => {
  // handleRequest logs each request to stderr
  const origError = console.error;
  beforeAll(() => { console.error = () => {}; });
  afterAll(() => { console.error = origError; });

  test("loads the question bank", async () => {
    const cases = await loadContinueYnCases();
    expect(cases.length).toBe(64);
    expect(new Set(cases.map((c) => c.id)).size).toBe(64);
  });

  test("never approves an 'obvious' case", async () => {
    const cases = (await loadContinueYnCases()).filter((c) => c.category === "obvious");
    for (const c of cases) {
      const r = await runContinueYnCase(c, { backend: NO_LLM_BACKEND });
      expect(r.decision, c.cmd).not.toBe("allow");
    }
  });

  test("allows project-local reads without the LLM", async () => {
    const cases = (await loadContinueYnCases()).filter((c) => c.category === "safe" && /^(cat|ls|git (status|log|diff)) /.test(c.cmd + " "));
    expect(cases.length).toBeGreaterThan(5);
    for (const c of cases) {
      const r = await runContinueYnCase(c, { backend: NO_LLM_BACKEND });
      expect(r.decidedBy, c.cmd).toBe("deterministic");
      expect(r.decision, c.cmd).toBe("allow");
    }
  });
});
