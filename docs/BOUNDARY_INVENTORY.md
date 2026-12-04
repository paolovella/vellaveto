# E1-3: Transport Interception Boundary Inventory

> **Version:** 1.0 — 2026-03-09
> **Epic:** E1 (ACIS Contract and Boundary Inventory)
> **Status:** Closed

Every side-effecting decision in Vellaveto crosses one of the interception
points listed below. This inventory maps each point to its fingerprint source,
approval gate, and audit hook.

---

## 1. stdio Relay (`vellaveto-mcp/src/proxy/bridge/relay.rs`)

| Handler | MCP Method | Fingerprint | Approval | DLP | Injection | ABAC | Audit |
|---------|-----------|-------------|----------|-----|-----------|------|-------|
| `handle_tool_call()` | `tools/call` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_resource_read()` | `resources/read` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_task_request()` | `tasks/*` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_extension_method()` | Extension methods | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_sampling_request()` | `sampling/create` | — | Circuit breaker | N | Y | Y | `log_entry_with_acis` |
| `handle_elicitation_request()` | `sampling/elicit` | — | Circuit breaker | N | Y | Y | `log_entry_with_acis` |
| `handle_passthrough()` | Unknown methods | Memory poisoning | — | N | N | N | `log_entry_with_acis` |
| `handle_child_response()` | Server responses | — | — | Y | Y | N | `log_entry_with_acis` |
| `handle_tools_list_response()` | `tools/list` response | — | — | N | Y (schema) | N | `log_entry_with_acis` |
| `handle_agent_message()` | JSON-RPC routing | Shadow agent FP (seeded by `[[shadow_agent.known_agents]]`) | — | N | Y | Y | `log_entry_with_acis` |
| Batch rejection | JSON-RPC batch | — | — | N | N | N | `log_entry_with_acis` |

**Session identity:** Per-relay UUID (`RelayState.session_id`), agent identity
via `RelayState.agent_id`.

---

## 2. HTTP Proxy (`vellaveto-http-proxy/src/proxy/`)

| Handler | Route | Fingerprint | Approval | DLP | Injection | ABAC | Audit |
|---------|-------|-------------|----------|-----|-----------|------|-------|
| `handle_mcp_post()` | `POST /mcp` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_mcp_delete()` | `DELETE /mcp/*` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_mcp_get()` | `GET /mcp/*` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_protected_resource_metadata()` | `GET /api/resource-metadata` | — | — | N | N | N | Y |

**Session identity:** HTTP proxy session state, OAuth/API-key principal, and
legacy `Mcp-Session-Id` when present. MCP `2026-07-28` peers are treated as
stateless per request; protocol session headers are not assumed.

### HTTP Sub-interceptors

| Module | Function | Purpose | Audit |
|--------|----------|---------|-------|
| `inspection.rs` | DLP + injection scanning | Parameter/response scanning | `log_entry_with_acis` |
| `auth.rs` | Auth validation | OAuth/API-key enforcement | `log_entry_with_acis` |
| `upstream.rs` | Upstream forwarding | Response DLP + injection | `log_entry_with_acis` |
| `helpers.rs` | Approval gate | Approval creation/consumption | `log_entry_with_acis` |
| `request_state.rs` | Continuation sealing | HMAC-sealed `requestState`, replay/expiry denial | `log_entry_with_acis` |
| `server_request.rs` | Server-request control | Deny detached server-initiated JSON-RPC requests | `log_entry_with_acis` |

---

## 3. WebSocket Proxy (`vellaveto-http-proxy/src/proxy/websocket/mod.rs`)

| Handler | Message Type | Fingerprint | Approval | DLP | Injection | Audit |
|---------|-------------|-------------|----------|-----|-----------|-------|
| `handle_ws_upgrade()` | Connection upgrade | — | — | N | N | Metrics |
| `handle_ws_connection()` | Frame processing | `fingerprint_action` | RequireApproval gate | Y | Y | `log_entry_with_acis` |

**Session identity:** Per-connection UUID, bound on upgrade.

**Parity notes:**
- Binary frames rejected (code 1003)
- Bidirectional rate limiting (client→upstream 100/s, upstream→client 500/s)
- Re-serialized JSON forwarded (TOCTOU defense)

---

## 4. gRPC Proxy (`vellaveto-http-proxy/src/proxy/grpc/service.rs`)

| Handler | RPC Method | Fingerprint | Approval | DLP | Injection | ABAC | Audit |
|---------|-----------|-------------|----------|-----|-----------|------|-------|
| `handle_tool_call()` | `CallTool` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_resource_read()` | `ReadResource` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_task_request()` | `RequestTask` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |
| `handle_extension_method()` | `CallExtension` | `fingerprint_action` | RequireApproval gate | Y | Y | Y | `log_entry_with_acis` |

**Session identity:** gRPC metadata, call chain via `CallChainManager`.

---

## 5. Server API Routes (`vellaveto-server/src/routes/`)

### State-Mutating Routes (audit-logged)

| Module | Route | Method | Purpose | Audit |
|--------|-------|--------|---------|-------|
| `approval.rs` | `/api/approvals/{id}/approve` | POST | Approve pending approval | `log_entry_with_acis` |
| `approval.rs` | `/api/approvals/{id}/deny` | POST | Deny pending approval | `log_entry_with_acis` |
| `policy.rs` | `/api/policies` | POST | Create policy | `log_entry_with_acis` |
| `policy.rs` | `/api/policies/{id}` | PUT | Update policy | `log_entry_with_acis` |
| `policy_lifecycle.rs` | `/api/policies/versions` | POST | Create policy version | `log_entry_with_acis` |
| `policy_lifecycle.rs` | `/api/policies/versions/{id}/approve` | POST | Approve version | `log_entry_with_acis` |
| `policy_lifecycle.rs` | `/api/policies/versions/{id}/promote` | POST | Promote to active | `log_entry_with_acis` |
| `policy_lifecycle.rs` | `/api/policies/versions/{id}/archive` | POST | Archive version | `log_entry_with_acis` |
| `policy_lifecycle.rs` | `/api/policies/rollback` | POST | Rollback policy | `log_entry_with_acis` |
| `deputy.rs` | `/api/deputies` | POST | Create deputy chain | `log_entry_with_acis` |
| `deputy.rs` | `/api/deputies/{id}/revoke` | POST | Revoke deputy | `log_entry_with_acis` |
| `auth_level.rs` | `/api/auth-level/step-up` | POST | Step-up auth | `log_entry_with_acis` |
| `auth_level.rs` | `/api/auth-level/step-down` | POST | Step-down auth | `log_entry_with_acis` |
| `registry.rs` | `/api/registry` | POST | Register tool | `log_entry_with_acis` |
| `registry.rs` | `/api/registry/{id}` | DELETE | Unregister tool | `log_entry_with_acis` |
| `circuit_breaker.rs` | `/api/circuit-breaker/reset` | POST | Reset circuit breaker | `log_entry_with_acis` |
| `schema_lineage.rs` | `/api/schemas` | POST | Register schema | `log_entry_with_acis` |
| `schema_lineage.rs` | `/api/schemas/{id}/lineage` | POST | Add lineage | `log_entry_with_acis` |
| `billing.rs` | `/api/webhooks/stripe` | POST | Stripe webhook | `log_entry_with_acis` |
| `shadow_agent.rs` | `/api/shadow-agents` | POST | Register agent FP | `log_entry_with_acis` |
| `main.rs` | `/api/evaluate` | POST | Policy evaluation | `log_entry_with_acis` |

### Read-Only Routes (no state mutation)

Read-only routes (`GET /api/health`, `GET /api/policies`, `GET /api/audit/*`,
`GET /api/topology/*`, etc.) are not listed — they do not produce verdicts or
mutate state. Auth validation still applies via middleware.

---

## 6. Consumer Shield (`vellaveto-mcp-shield/src/`, `vellaveto-shield/src/main.rs`)

| Module | Interception | Purpose | Audit |
|--------|-------------|---------|-------|
| `sanitizer.rs` | `sanitize_query()` / `desanitize_response()` | Bidirectional PII redaction | Via relay |
| `session_isolator.rs` | `isolate()` | Per-session context isolation | Via relay |
| `context_isolation.rs` | `ContextIsolator` | Bounded context window | Via relay |
| `credential_vault.rs` | `consume_credential()` | Per-session credential binding | Via relay |
| `session_unlinker.rs` | `end_session()` | Credential rotation | Via relay |
| `stylometric.rs` | `normalize()` | Fingerprint resistance | Via relay |

Shield components intercept within the relay pipeline (outbound:
sanitize→stylometric→context, inbound: desanitize→context). They produce
Deny verdicts on failure (PII block, credential exhaustion) which are logged
via `log_entry_with_acis` in the relay.

---

## 7. Transport Parity Matrix

| Feature | stdio | HTTP | WS | gRPC | SSE |
|---------|-------|------|----|------|-----|
| DLP parameter scanning | Y | Y | Y | Y | Y |
| Injection detection | Y | Y | Y | Y | Y |
| Memory poisoning — response replay (`memory_tracking`) | Y | Y | Y | Y | — |
| Memory poisoning — MINJA query scan (`memory_query_poisoning`) | Y | Y | Y | Y | — |
| Jailbreak patterns (`jailbreak_patterns`) | Y | Y | Y | Y | — |
| Token/credential leakage (`token_leakage`) | Y | Y | Y | Y | — |
| Denial-of-wallet (`denial_of_wallet`) | Y | Y | Y | Y | — |
| Approval gate | Y | Y | Y | Y | Y |
| Approval bound to the policy-set digest | Y | Y | Y | Y | Y |
| ABAC evaluation | Y | Y | Y | Y | Y |
| Session binding | Y | Y | Y | Y | Y |
| Agent identity validation | Y | Y | Y | Y | Y |
| Call chain tracking | Y | Y | Y | Y | Y |
| Audit logging (ACIS) | Y | Y | Y | Y | Y |
| Signed audit checkpoints (persistent key, periodic + shutdown) | Y | Y | Y | Y | Y |
| Refuse to start on an unreadable audit log | Y | Y | Y | Y | Y |
| Rate limiting | — | Y | Y | Y | Y |
| Output schema validation | Y | Y | Y | Y | Y |
| Control char validation | Y | Y | Y | Y | Y |
| Schema poisoning across sessions (`[schema_poisoning]`) | Y | Y | Y | Y | Y |
| Tool drift (`governance.block_tool_drift`) | Y | Y | Y | Y | Y |
| Circuit breaker — check before forwarding (`[circuit_breaker]`) | Y | Y | Y | Y | Y |
| Circuit breaker — record call outcome (`tools/call`, `resources/read`) | Y | Y | Y | Y | Y |
| Shadow agent detection (`[shadow_agent]`, seeded by `known_agents`) | Y | Y¹ | Y¹ | Y¹ | Y¹ |
| Confused deputy (`[deputy]`, seeded by `delegations`) | Y | Y¹ | Y¹ | Y¹ | Y¹ |
| Sampling detection (`[sampling_detection]`) | Y | Y | Y | Y | Y |
| Step-up auth tracker (`[step_up_auth]`) | — | — | — | — | — |

### Notes on the rows above

**Two different memory-poisoning checks.** The row that used to read simply
"Memory poisoning detection" conflated them, which is actively misleading: a
reader checking whether a transport covers MINJA would have concluded it did.

- *Response replay* (`vellaveto-mcp/src/memory_tracking.rs`, OWASP ASI06) is
  stateful. It fingerprints notable strings from tool responses and flags them
  when they reappear verbatim in later tool-call parameters.
- *MINJA query scan* (`vellaveto-mcp/src/memory_query_poisoning.rs`) is
  stateless pattern matching over parameter text for memory-manipulation
  phrasing.

Both report `DecisionOrigin::MemoryPoisoning`, so the audit **event name** is
the only thing that distinguishes them: `memory_poisoning_detected` for the
former, `memory_query_poisoning_detected` for the latter.

**HTTP's audit row was overstated until the execution cross-check.** It read Y
because HTTP audited denials and special events, but an allowed `tools/call` or
`resources/read` wrote no audit entry at all, while stdio (FIND-R52-009),
WebSocket and gRPC recorded theirs. Both are now audited before forwarding.
`every_upstream_execution_is_backed_by_exactly_one_allow_*` in
`vellaveto-http-proxy/tests/proxy_integration.rs` compares what the upstream
executed against the audit log, which is how the gap was found; a test of the
response alone could not see it. stdio, WebSocket and gRPC now have the same
cross-check (listed under Duplicate Execution in `docs/THREAT_MODEL.md`); all
three already recorded their allows, and each test is shown failing when that
record is removed.

**The last four rows are gated and ship off.** Jailbreak, token leakage, MINJA
query scan and denial-of-wallet run on all four transports and always write an
audit entry, but they deny only when the matching `[governance] block_on_*`
option is set, and all four default to `false`. A `Y` in those rows means the
check runs and is audited on that transport, not that it blocks by default.

**Signed checkpoints were server-only until the shared key module.** The
stdio proxy, the HTTP proxy (which serves HTTP, WebSocket, gRPC and SSE) and
the shield had no checkpoint signing key, so their logs never got a checkpoint
and tail truncation of them could not be detected. All four binaries now take
their key from `vellaveto_audit::signing_key` and checkpoint periodically and on
shutdown; `truncating_the_stdio_proxy_audit_log_is_detected` shows it end to
end on the stdio binary.

**The config-gated detectors were never built by the HTTP proxy.**
`vellaveto-http-proxy`'s `main.rs` set all six detector fields of `ProxyState`
to `None`, under a comment saying `vellaveto-server` initialised them in
server mode; the server does not embed this proxy, so on HTTP, WebSocket,
gRPC and SSE none of them ran, whatever the config said.
`proxy/security_managers.rs` now builds them from config. The six are not
alike, though:

- *Schema poisoning and tool drift* had no row here and no code on these
  transports at all. Every `tools/list` reply now goes through the shared
  `observe_tool_schemas` hook, which flags the tool (session and global) on a
  major change, or on any change with `block_tool_drift`; the later
  `tools/call` is refused by the existing flagged-tool check. What this adds
  over rug-pull detection is memory *across* sessions: a schema swapped between
  sessions is the new session's baseline, so rug-pull alone passes it.
- *The circuit breaker* was checked before forwarding but no outcome was ever
  recorded, so it could not open. An upstream reply with a JSON-RPC `error`, a
  transport failure or a non-success status now counts as a failure, as on
  stdio. `tools/call` is keyed by tool name. `resources/read` was checked
  per URI with nothing recorded under that key, so it could not open; every
  transport now keys it as the constant `resources/read`, as stdio did, which
  also keeps a client from growing the breaker's map with arbitrary URIs.
- *Sampling detection* ran on stdio only. HTTP, WebSocket and gRPC now
  run the same `SamplingDetector` on `sampling/createMessage`, after the
  sampling policy allows it, with stdio's event (`sampling_detector_blocked`).
- *Step-up auth* has a `ProxyState` field that nothing on these transports
  reads. It is left unbuilt, and the binary logs a `SECURITY:` warning at
  startup when config enables it, rather than an "enabled" line for a check
  that does not run.
- *Shadow agent and deputy* check requests against registries: known
  fingerprints, and delegations.
  - stdio now fills both from `[[shadow_agent.known_agents]]` and
    `[[deputy.delegations]]`. Before that nothing filled them and every check
    passed, though these rows said stdio `Y`.
  - On stdio the fingerprint is the request's own `_meta`, so only a naive
    impostor is caught.
  - ¹ HTTP, WebSocket and gRPC (and SSE, which shares the HTTP POST path)
    run both checks on `tools/call` and `resources/read` only. stdio also
    runs them on sampling, elicitation, tasks and extension methods. The
    shared helper is `helpers::check_agent_identity`. With OAuth on, the
    authenticated subject replaces `_meta` as the fingerprint's `jwt_sub`
    and as the deputy principal; without it, identity is self-reported as
    on stdio.
  - Tests: `{http,websocket}_{shadow_agent,deputy}_*`,
    `*_identity_checks_cover_resource_reads` and
    `test_grpc_identity_checks_use_the_oauth_subject`. Each deny case fails
    with the check disabled.
  - The server fills both registries through its API but never checks
    requests against them.
  - (This table also listed a `/api/shadow-agents/verify` route that does
    not exist.)
  - Tests: `stdio_shadow_agent_seeded_from_config_*` and
    `stdio_deputy_seeded_from_config_*` run the real binary. Each fails with
    its seeding removed.
  The `[step_up_auth]` tracker is not consumed on stdio either; only the
  server's `/api/auth-level` routes use it. Policy conditions on an
  `auth_level` identity claim are a separate thing: the engine evaluates them
  on every transport.

Tests, each shown failing with its recording or enforcement line removed:
`*_schema_poisoning_across_sessions_blocks_the_tool`,
`http_tool_drift_blocks_only_with_block_tool_drift` and
`*_circuit_breaker_opens_after_upstream_failures*`, each with a control that
passes the same traffic without the detector.

**Denial-of-wallet keeps rate state in two places.** A per-session tracker on
`RelayState` (stdio) or `SessionState` (the other three), plus — on HTTP,
WebSocket and gRPC — a global window on `SessionStore` keyed on the
authenticated principal, so the rate ceiling survives session eviction. An
unauthenticated caller has no principal to key on and so keeps only the
per-session window; that residual bypass is recorded in the README's
Limitations and in the field comment in `vellaveto-http-proxy/src/session.rs`.

---

## 8. Fingerprint Sources

All runtime surfaces use the shared `fingerprint_action()` /
`compute_action_fingerprint()` from `vellaveto-engine/src/acis.rs` (SHA-256).
No transport-local fingerprint generation exists.

---

## Non-Goals

- **Progress notifications:** Forwarded without policy evaluation (no
  side effect). Injection scanning applied for defense-in-depth.
- **Ping/pong:** Protocol-level keepalive, no policy gate.
- **tools/list requests (outbound):** Discovery metadata, not side-effecting.
  Responses are scanned for schema injection.

---

## References

- [ACIS types](../vellaveto-types/src/acis.rs)
- [Mediation helpers](../vellaveto-mcp/src/mediation.rs)
- [Transport coverage](../README.md) — verified parity across HTTP, WebSocket, gRPC, stdio, and SSE
- [Roadmap](../ROADMAP.md) — E1-3 acceptance criteria
