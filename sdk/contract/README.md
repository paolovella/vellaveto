# SDK live-server contract

Every SDK suite in this repository mocks HTTP. That shows an SDK agrees with
itself, and nothing more. Three separate wire bugs shipped behind green suites
for exactly that reason:

- the Python SDK raised `AttributeError` on every `Deny`;
- every SDK sent request-context fields the server refuses, so no Python
  framework integration had ever received a policy decision from a real server;
- Go, TypeScript and Java simulator, config, policy-list and approval methods
  could not parse what the server actually returns, and some could not be
  called successfully at all.

`live-cases.json` is the set of expectations the four SDKs' live tests share.
Each one follows from the policies in `examples/default.toml`.

| SDK | Live test |
|---|---|
| Python | `sdk/python/tests/test_live_server.py` |
| Go | `sdk/go/live_test.go` (`-run TestLive`) |
| TypeScript | `sdk/typescript/tests/live.test.ts` |
| Java | `sdk/java/src/test/java/com/vellaveto/LiveServerTest.java` |

CI runs them in `.github/workflows/sdk-live-contract.yml`, against a server
built from the same commit. It triggers on server crate changes as well as SDK
changes. `scripts/check-sdk-live-contract.sh`, run from `ci.yml`, fails if
those triggers narrow, if a live test stops being run, or if
`VELLAVETO_LIVE_REQUIRED` is dropped.

## Running locally

```bash
cargo build -p vellaveto-server --bin vellaveto
export VELLAVETO_API_KEY="$(openssl rand -hex 32)"
target/debug/vellaveto serve --config examples/default.toml --port 3000 &

export VELLAVETO_LIVE_URL=http://127.0.0.1:3000 VELLAVETO_LIVE_REQUIRED=1
(cd sdk/python && python -m pytest tests/test_live_server.py)
(cd sdk/go && go test -run TestLive ./)
(cd sdk/typescript && npx jest tests/live.test.ts)
(cd sdk/java && mvn test -Dtest=LiveServerTest -Dsurefire.failIfNoSpecifiedTests=false)
```

Without `VELLAVETO_LIVE_URL` the live tests skip, so the ordinary suites are
unaffected. With `VELLAVETO_LIVE_REQUIRED=1` a missing or unreachable server
fails them instead.

## What is not covered

- **Resolving an approval.** The server enforces separation of duties: the
  principal that triggered an approval cannot approve or deny it, so with one
  API key the tests can only check that the approval is listed.
- **Methods behind subsystems `default.toml` leaves off**: discovery,
  projector, metering, ZK audit, federation and SOC 2/DORA evidence. A one-off
  probe with discovery, projector, metering and SOC 2 enabled found the
  Python and Go methods agreeing with the server, but nothing keeps them that
  way, and ZK audit and federation were not probed at all.
- **Python has no simulator methods**, so its live test covers evaluate,
  policies, reload and approvals only.
- **Every other request and response type**, beyond the methods listed in
  `live-cases.json`.
