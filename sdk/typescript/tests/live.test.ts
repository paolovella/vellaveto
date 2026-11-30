/**
 * Contract tests against a real Vellaveto server.
 *
 * Every other test in this suite mocks fetch, so it can only show that the
 * client agrees with itself. That is how simulate() and batchEvaluate()
 * returned raw verdicts, listPendingApprovals() returned the server's wrapper
 * object under Approval[], and the Claude Agent integration was refused with
 * 422 on every call, while the suite stayed green.
 *
 * These drive the client against a running server with the expectations in
 * sdk/contract/live-cases.json, which the Python, Go and Java SDKs read too.
 * CI starts the server in the sdk-live-contract workflow.
 *
 * Set VELLAVETO_LIVE_URL (and VELLAVETO_API_KEY) to run them. Without it they
 * skip, unless VELLAVETO_LIVE_REQUIRED=1, in which case they fail.
 */
import { readFileSync } from "fs";
import { join } from "path";
import { VellavetoClient, Verdict } from "../src";

const LIVE_URL = process.env.VELLAVETO_LIVE_URL ?? "";
const REQUIRED = process.env.VELLAVETO_LIVE_REQUIRED === "1";

interface LiveAction {
  tool: string;
  function: string;
  parameters: Record<string, unknown>;
}
interface VerdictCase {
  name: string;
  action: LiveAction;
  context?: { agent_id?: string; tenant_id?: string };
  verdict: string;
  reason_contains?: string;
  approval_id?: boolean;
}
interface Cases {
  evaluate: VerdictCase[];
  simulate: VerdictCase[];
  batch: { actions: LiveAction[]; verdicts: string[] };
  validate: { config: string; valid: boolean; policy_count: number };
  diff: { before: string; after: string; modified: string[] };
  policies: { count: number; types: Record<string, string> };
  reload: { count: number };
}

const cases: Cases = JSON.parse(
  readFileSync(join(__dirname, "..", "..", "contract", "live-cases.json"), "utf8")
);

if (!LIVE_URL && REQUIRED) {
  test("live server is configured", () => {
    throw new Error("VELLAVETO_LIVE_REQUIRED=1 but VELLAVETO_LIVE_URL is not set");
  });
}

const describeLive = LIVE_URL ? describe : describe.skip;

describeLive("live server contract", () => {
  // Built in beforeAll: a skipped describe still runs its body at collection
  // time, and the client refuses an empty baseUrl.
  let client: VellavetoClient;

  beforeAll(async () => {
    client = new VellavetoClient({
      baseUrl: LIVE_URL,
      apiKey: process.env.VELLAVETO_API_KEY,
    });
    // Unreachable is a failure here, never a skip.
    expect((await client.health()).status).toBe("ok");
  });

  const check = (c: VerdictCase, verdict: Verdict, reason?: string): void => {
    expect(verdict).toBe(c.verdict as Verdict);
    if (c.reason_contains) expect(reason ?? "").toContain(c.reason_contains);
  };

  it.each(cases.evaluate.map((c) => [c.name, c] as const))("evaluate: %s", async (_n, c) => {
    const r = await client.evaluate(c.action, c.context);
    check(c, r.verdict, r.reason);
    if (c.approval_id) expect(r.approval_id).toBeTruthy();
  });

  it.each(cases.simulate.map((c) => [c.name, c] as const))("%s", async (_n, c) => {
    const r = await client.simulate(c.action);
    check(c, r.verdict, r.reason);
  });

  it("batchEvaluate", async () => {
    const r = await client.batchEvaluate(cases.batch.actions);
    expect(r.results.map((x) => x.verdict)).toEqual(cases.batch.verdicts);
  });

  it("validateConfig and diffConfigs", async () => {
    const v = await client.validateConfig(cases.validate.config);
    expect(v.valid).toBe(cases.validate.valid);
    const d = await client.diffConfigs(cases.diff.before, cases.diff.after);
    expect(d.modified.map((m) => m.name)).toEqual(cases.diff.modified);
  });

  it("listPolicies and reloadPolicies", async () => {
    const ps = await client.listPolicies();
    expect(ps.length).toBe(cases.policies.count);
    const types = Object.fromEntries(ps.map((p) => [p.name, p.policy_type]));
    for (const [name, variant] of Object.entries(cases.policies.types)) {
      expect(types[name]).toBe(variant);
    }
    expect((await client.reloadPolicies()).count).toBe(cases.reload.count);
  });

  it("listPendingApprovals includes the approval just created", async () => {
    const c = cases.evaluate.find((x) => x.approval_id);
    expect(c).toBeDefined();
    const r = await client.evaluate((c as VerdictCase).action);
    const pending = await client.listPendingApprovals();
    expect(Array.isArray(pending)).toBe(true);
    expect(pending.map((a) => a.id)).toContain(r.approval_id);
  });
});
