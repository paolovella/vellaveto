#!/usr/bin/env bash
#
# check-parity-trigger-coverage.sh — the parity guards must be able to RUN on
# the code they guard.
#
# check-verus-parity.sh and check-kani-parity.sh are the binding between a proof
# and the code that ships: they read named production files and assert the
# symbols the kernels prove still exist there. That binding is worth nothing on
# a pull request that never starts them.
#
# This was a live hole. formal-verification.yml fires on a hand-maintained list
# of 14 paths, and 44 of the 68 production files check-verus-parity.sh reads
# were not reachable from it — every file in vellaveto-approval, -audit,
# -cluster, -config, -http-proxy and -server, plus most of -mcp and -types.
# Editing vellaveto-audit/src/merkle.rs, the implementation the MERKLE kernels
# prove, started no formal job at all. The gap was invisible because the guards
# still ran on other pull requests and still passed.
#
# What this does NOT claim: behavioural drift was never unguarded. The 46
# `verus_spec_differential` modules are #[cfg(test)] inside the production
# crates, so `cargo test --workspace` in ci.yml runs them on every non-doc
# change. What the path gap lost was symbol-level parity and prover re-runs.
#
# Usage: bash formal/tools/check-parity-trigger-coverage.sh
# Exit:  0 = every guarded file can start the workflow, 1 = drift
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$PROJECT_DIR" || exit 1

FAILED=0

fail() {
    echo "  DRIFT: $1"
    FAILED=1
}

PARITY_WORKFLOW=".github/workflows/formal-parity.yml"
PARITY_GUARDS=(
    "formal/tools/check-verus-parity.sh"
    "formal/tools/check-kani-parity.sh"
)

echo "=== Parity Trigger Coverage ==="

# ── 1. The production files the parity guards read ────────────────────────
#
# Every production path in both guards is a literal assignment of the form
#   PROD_SOMETHING="$PROJECT_DIR/vellaveto-crate/src/file.rs"
# so a grep for the path shape finds all of them. Comments are stripped first,
# but the match is deliberately left as a SUPERSET of what the guards execute:
# for a trigger allowlist, covering a file the guard does not read costs one
# cheap job, while missing one is the bug this exists to prevent.
guarded_files=()
for guard in "${PARITY_GUARDS[@]}"; do
    if [ ! -f "$guard" ]; then
        fail "missing parity guard $guard"
        continue
    fi
    while IFS= read -r f; do
        [ -n "$f" ] && guarded_files+=("$f")
    done < <(sed 's/#.*//' "$guard" \
        | grep -oE 'vellaveto-[a-z-]+/src/[A-Za-z0-9_/.-]+\.rs' \
        | sort -u)
done

# Keep only paths that exist. A guard pointing at a moved file is a real
# problem, but it is that guard's own failure to report, not this one's.
existing_files=()
for f in "${guarded_files[@]}"; do
    [ -f "$f" ] && existing_files+=("$f")
done

# An extraction that yields nothing would make every check below pass by
# comparing against an empty list — the exact way a guard goes blind. A sibling
# guard of this one shipped that bug once, so it is asserted rather than
# assumed.
if [ "${#existing_files[@]}" -eq 0 ]; then
    fail "parsed no production files out of the parity guards (did their structure change?)"
    echo ""
    echo "=== FAILED ==="
    exit 1
fi
echo "  production files read by the parity guards: ${#existing_files[@]}"

# ── 2. The workflow's trigger paths ───────────────────────────────────────
if [ ! -f "$PARITY_WORKFLOW" ]; then
    fail "missing $PARITY_WORKFLOW — the parity guards have no broad trigger"
    echo ""
    echo "=== FAILED ==="
    exit 1
fi

trigger_paths=()
while IFS= read -r tp; do
    [ -n "$tp" ] && trigger_paths+=("$tp")
done < <(sed -n 's/^[[:space:]]*-[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p' "$PARITY_WORKFLOW" | sort -u)

if [ "${#trigger_paths[@]}" -eq 0 ]; then
    fail "parsed no trigger paths out of $PARITY_WORKFLOW (did its structure change?)"
    echo ""
    echo "=== FAILED ==="
    exit 1
fi
echo "  distinct trigger paths declared:            ${#trigger_paths[@]}"

# ── 3. Reachability, with GitHub's glob semantics ─────────────────────────
#
# Implemented as an anchored regex rather than a bash `case` pattern on
# purpose: in `case`, `*` also matches `/`, which is MORE permissive than
# GitHub. That difference would make this guard report a file as covered when
# a pull request touching it would start nothing — failing in the one direction
# a coverage guard must never fail in.
#   **  ->  .*        (spans directory separators)
#   *   ->  [^/]*     (one path segment)
path_to_regex() {
    local pattern="$1" out=""
    # Escape regex metacharacters that are literal in a path filter, keeping
    # '*' for the two substitutions below.
    pattern="$(printf '%s' "$pattern" | sed -e 's/[.[\()+?^$|{}]/\\&/g')"
    # Order matters: '**' must be consumed before single '*'.
    out="$(printf '%s' "$pattern" | sed -e 's/\*\*/\x01/g' -e 's/\*/[^\/]*/g' -e 's/\x01/.*/g')"
    printf '^%s$' "$out"
}

uncovered=0
for f in "${existing_files[@]}"; do
    covered=0
    for tp in "${trigger_paths[@]}"; do
        if printf '%s\n' "$f" | grep -qE "$(path_to_regex "$tp")"; then
            covered=1
            break
        fi
    done
    if [ "$covered" -eq 0 ]; then
        fail "$f is read by a parity guard but matches no path in $PARITY_WORKFLOW, so a pull request editing it alone runs no parity job"
        uncovered=$((uncovered + 1))
    fi
done

if [ "$uncovered" -eq 0 ]; then
    echo "  OK: every guarded production file can start the parity workflow"
fi

# ── 4. Proof-to-code links must be followable by a reader ─────────────────
#
# The ledger under formal/ is the map from each kernel to the production code it
# covers; following it is how a reviewer checks that a proof is about the
# shipped algorithm. Its 153 links, and six more in two sibling docs, were
# absolute paths into one developer's home directory, so every one of them was
# dead for every other reader while the targets themselves were correct.
#
# Scoped to markdown link targets under formal/. A local absolute path printed
# by a local-only developer script is not this defect: scripts/r238-sweep.sh
# echoes where that machine's swarm logs land, which really is outside the repo.
while IFS= read -r doc; do
    hits="$(grep -oE '\]\(/(home|Users)/[^)]*\)' "$doc" | wc -l | tr -d ' ')"
    if [ "$hits" != "0" ]; then
        fail "$doc has $hits markdown link target(s) pointing at an absolute developer path; use a repo-relative path so the proof-to-code map is followable"
    fi
done < <(find formal -name '*.md' -type f | sort)

echo ""
if [ "$FAILED" -ne 0 ]; then
    echo "=== FAILED ==="
    exit 1
fi
echo "=== ALL CHECKS PASSED ==="
exit 0
