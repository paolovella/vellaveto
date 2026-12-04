/**
 * Response bodies in the shapes a real server sends.
 *
 * Captured from a running `vellaveto serve --config examples/default.toml`.
 * The other fixtures in this suite were written to match the client, which is
 * how simulate()/batchEvaluate() returned raw externally tagged verdicts under
 * the Verdict type, listPolicies() returned objects under a string
 * `policy_type`, listPendingApprovals() returned the server's wrapper object
 * under Approval[], and reloadPolicies() reported an undefined count.
 */
import { VellavetoClient, Verdict } from "../src";

const mockFetch = jest.fn();
(global as unknown as { fetch: unknown }).fetch = mockFetch;

function respond(body: unknown): void {
  const text = JSON.stringify(body);
  mockFetch.mockResolvedValueOnce({
    ok: true,
    status: 200,
    statusText: "OK",
    headers: new Headers(),
    json: () => Promise.resolve(JSON.parse(text)),
    text: () => Promise.resolve(text),
  });
}

const client = (): VellavetoClient =>
  new VellavetoClient({ baseUrl: "http://127.0.0.1:3999", apiKey: "k" });

const action = { tool: "file", function: "read", parameters: { path: "/a/.ssh/id" } };
const CRED = "Parameter 'path' value triggered constraint (policy 'Block credential files')";

beforeEach(() => mockFetch.mockReset());

describe("simulate()", () => {
  it.each([
    [{ Deny: { reason: CRED } }, Verdict.Deny, CRED],
    [{ RequireApproval: { reason: "needs operator" } }, Verdict.RequireApproval, "needs operator"],
    ["Allow", Verdict.Allow, undefined],
  ])("normalizes %j", async (wire, want, reason) => {
    respond({ verdict: wire, trace: {}, policies_checked: 1, duration_us: 66 });
    const r = await client().simulate(action);
    expect(r.verdict).toBe(want);
    expect(r.reason).toBe(reason);
    expect(r.policies_checked).toBe(1);
  });

  it("refuses an ambiguous verdict", async () => {
    respond({ verdict: { Allow: {}, Deny: { reason: "x" } }, trace: {}, policies_checked: 1, duration_us: 1 });
    expect((await client().simulate(action)).verdict).toBe(Verdict.Deny);
  });
});

describe("batchEvaluate()", () => {
  it("normalizes every result's verdict", async () => {
    respond({
      results: [
        { action_index: 0, verdict: "Allow", trace: {} },
        { action_index: 1, verdict: { Deny: { reason: CRED } }, trace: {} },
      ],
      summary: { total: 2, allowed: 1, denied: 1, errors: 0, duration_us: 34464 },
    });
    const r = await client().batchEvaluate([action, action]);
    expect(r.results.map((x) => x.verdict)).toEqual([Verdict.Allow, Verdict.Deny]);
    expect(r.results[1].reason).toBe(CRED);
    expect(r.summary.total).toBe(2);
  });
});

describe("listPolicies()", () => {
  it("returns the variant name for policy_type", async () => {
    respond([
      {
        id: "*:*:default-credential-block",
        name: "Block credential files",
        policy_type: { Conditional: { conditions: { on_no_match: "continue" } } },
        priority: 300,
      },
      { id: "file:read:default-allow", name: "Allow file reads", policy_type: "Allow", priority: 100 },
    ]);
    const ps = await client().listPolicies();
    expect(ps.map((p) => p.policy_type)).toEqual(["Conditional", "Allow"]);
    expect(ps[0].priority).toBe(300);
  });

  it("refuses an ambiguous policy_type", async () => {
    respond([{ id: "a", name: "a", policy_type: { Allow: {}, Deny: {} }, priority: 1 }]);
    await expect(client().listPolicies()).rejects.toThrow("policy_type");
  });
});

describe("listPendingApprovals()", () => {
  it("unwraps the server's response", async () => {
    respond({
      approvals: [{ id: "bfe9c21e", action: { tool: "shell", function: "exec" }, reason: "r" }],
      count: 1,
      total: 1,
      truncated: false,
    });
    const as = await client().listPendingApprovals();
    expect(Array.isArray(as)).toBe(true);
    expect(as.map((a) => a.id)).toEqual(["bfe9c21e"]);
  });

  it("still accepts a bare list", async () => {
    respond([{ id: "a" }]);
    expect((await client().listPendingApprovals()).length).toBe(1);
  });

  it("refuses an unknown shape instead of returning nothing", async () => {
    respond({ items: [] });
    await expect(client().listPendingApprovals()).rejects.toThrow("approvals");
  });
});

describe("reloadPolicies()", () => {
  it("reports the count the server sends as `reloaded`", async () => {
    respond({ reloaded: 7, status: "ok" });
    const r = await client().reloadPolicies();
    expect(r.count).toBe(7);
    expect(r.reloaded).toBe(7);
  });
});
