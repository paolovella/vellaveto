#!/usr/bin/env bash
#
# Keep the SDK live-server contract gate from quietly narrowing.
#
# sdk-live-contract.yml is the only CI job that runs an SDK against a real
# server. Every other SDK test mocks HTTP, which is how three separate wire
# bugs shipped behind green suites. The gate is only worth having if it runs
# on server-side changes as well as SDK ones, and if it cannot pass by
# skipping. This checks both:
#
#   - each trigger (push and pull_request) lists every required path;
#   - the workflow sets VELLAVETO_LIVE_REQUIRED=1, so a missing server fails
#     instead of skipping;
#   - all four SDK live tests exist and the workflow runs each one;
#   - the case file they share exists.
#
# Usage: bash scripts/check-sdk-live-contract.sh [workflow-file]
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
wf="${1:-$root/.github/workflows/sdk-live-contract.yml}"

fail=0
err() {
  echo "sdk-live-contract: $*" >&2
  fail=1
}

if [ ! -f "$wf" ]; then
  echo "sdk-live-contract: workflow not found: $wf" >&2
  exit 1
fi

required_paths=(
  "sdk/**"
  "vellaveto-*/**"
  "examples/default.toml"
  "Cargo.toml"
  "Cargo.lock"
  ".github/workflows/sdk-live-contract.yml"
)

# The paths list under one trigger: the quoted entries between "<trigger>:" and
# the next key at the same or shallower indentation.
paths_for() {
  awk -v trig="$1" '
    $0 ~ "^  " trig ":" { in_trig = 1; next }
    in_trig && /^  [a-z_]+:/ { in_trig = 0 }
    in_trig && /^    paths:/ { in_paths = 1; next }
    in_paths && /^      - / { sub(/^      - /, ""); gsub(/"/, ""); print; next }
    in_paths { in_paths = 0 }
  ' "$wf"
}

for trig in push pull_request; do
  got="$(paths_for "$trig")"
  # An extraction that matches nothing would make every check below vacuous.
  if [ -z "$got" ]; then
    err "no paths list found under '$trig' (or it could not be parsed)"
    continue
  fi
  for p in "${required_paths[@]}"; do
    if ! grep -Fxq -- "$p" <<<"$got"; then
      err "'$trig' trigger does not include \"$p\""
    fi
  done
done

if ! grep -Eq '^\s+VELLAVETO_LIVE_REQUIRED:\s*"?1"?\s*$' "$wf"; then
  err "VELLAVETO_LIVE_REQUIRED is not set to 1, so the tests could pass by skipping"
fi

tests=(
  "sdk/python/tests/test_live_server.py"
  "sdk/go/live_test.go"
  "sdk/typescript/tests/live.test.ts"
  "sdk/java/src/test/java/com/vellaveto/LiveServerTest.java"
)
markers=(
  "tests/test_live_server.py"
  "-run TestLive"
  "tests/live.test.ts"
  "-Dtest=LiveServerTest"
)
for i in "${!tests[@]}"; do
  [ -f "$root/${tests[$i]}" ] || err "missing live test ${tests[$i]}"
  grep -Fq -- "${markers[$i]}" "$wf" || err "workflow does not run ${tests[$i]} (expected \"${markers[$i]}\")"
done

[ -f "$root/sdk/contract/live-cases.json" ] || err "missing sdk/contract/live-cases.json"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "SDK live-server contract gate: triggers, required flag and all four tests present."
