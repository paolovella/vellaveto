/**
 * The Claude Agent integration's request context.
 *
 * VellavetoToolPermission used to add metadata unconditionally
 * ({ sdk: "claude_agent_sdk" }). The server's EvaluationContext is
 * deny_unknown_fields, so every call it made was refused with 422 and, with
 * denyOnError defaulting to true, denied -- the integration never received a
 * policy decision. There were no tests for this file at all.
 */
import type { VellavetoClient as Client } from "../src";

const mockFetch = jest.fn();
(global as unknown as { fetch: unknown }).fetch = mockFetch;

function allowResponse(): unknown {
  return {
    ok: true,
    status: 200,
    statusText: "OK",
    headers: new Headers(),
    json: () => Promise.resolve({ verdict: "Allow" }),
    text: () => Promise.resolve('{"verdict":"Allow"}'),
  };
}

const ACCEPTED = new Set(["agent_id", "tenant_id"]);

// Fresh modules per case: the deprecation warning is once per process.
function load(): {
  VellavetoClient: typeof Client;
  VellavetoToolPermission: new (c: Client, o?: Record<string, unknown>) => {
    check(name: string, args: Record<string, unknown>, agentName?: string): Promise<boolean>;
  };
} {
  let mod: ReturnType<typeof load> | undefined;
  jest.isolateModules(() => {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const client = require("../src");
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const ca = require("../src/claude-agent");
    mod = { VellavetoClient: client.VellavetoClient, VellavetoToolPermission: ca.VellavetoToolPermission };
  });
  return mod!;
}

describe("VellavetoToolPermission context", () => {
  let warn: jest.SpyInstance;
  beforeEach(() => {
    mockFetch.mockReset();
    warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
  });
  afterEach(() => warn.mockRestore());

  const notSentWarnings = (): string[] =>
    warn.mock.calls.map((c) => String(c[0])).filter((m) => m.includes("not sent"));

  it("sends only server-accepted fields, and never warns for its own state", async () => {
    const { VellavetoClient, VellavetoToolPermission } = load();
    const client = new VellavetoClient({ baseUrl: "http://localhost:8080" });
    const perm = new VellavetoToolPermission(client, { agentId: "a1", tenantId: "t1" });
    for (let i = 0; i < 3; i++) {
      mockFetch.mockResolvedValueOnce(allowResponse());
      // agentName used to be injected into metadata; the call chain grows each time.
      await expect(perm.check("read_file", { path: "/tmp/x" }, "assistant")).resolves.toBe(true);
    }
    for (const call of mockFetch.mock.calls) {
      const ctx = JSON.parse(call[1].body).context;
      expect(Object.keys(ctx).every((k) => ACCEPTED.has(k))).toBe(true);
      expect(ctx).toEqual({ agent_id: "a1", tenant_id: "t1" });
    }
    expect(notSentWarnings()).toEqual([]);
  });

  it("warns once when the caller supplies sessionId or metadata", () => {
    const { VellavetoClient, VellavetoToolPermission } = load();
    const client = new VellavetoClient({ baseUrl: "http://localhost:8080" });
    new VellavetoToolPermission(client, { sessionId: "s1", metadata: { k: "v" } });
    new VellavetoToolPermission(client, { sessionId: "s2" });
    const msgs = notSentWarnings();
    expect(msgs).toHaveLength(1);
    expect(msgs[0]).toContain("sessionId, metadata");
  });
});
