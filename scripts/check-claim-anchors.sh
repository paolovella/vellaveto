#!/usr/bin/env bash
#
# check-claim-anchors.sh — validate public claim surfaces have evidence hooks.

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

failures=0

fail() {
    echo "FAIL: $*" >&2
    failures=1
}

search_pattern() {
    local pattern="$1"
    shift

    if command -v rg >/dev/null 2>&1; then
        rg -n "$pattern" "$@" 2>/dev/null
        return
    fi

    grep -EnH -- "$pattern" "$@" 2>/dev/null
}

count_pattern() {
    local pattern="$1"
    local file="$2"

    (search_pattern "$pattern" "$file" || true) | wc -l | tr -d ' '
}

require_pattern() {
    local file="$1"
    local pattern="$2"
    local label="$3"

    if ! search_pattern "$pattern" "$file" >/dev/null; then
        fail "$file missing $label"
    fi
}

# Read from scripts/evidence-docs.txt -- the same list the generator uses, so
# the two cannot drift. Resolved from BASH_SOURCE, not the cwd.
evidence_docs_file="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/evidence-docs.txt"
if [ ! -f "$evidence_docs_file" ]; then
    fail "missing $evidence_docs_file"
    exit 1
fi
public_evidence_docs=()
while IFS= read -r line; do
    case "$line" in ''|'#'*) continue ;; esac
    public_evidence_docs+=("$line")
done < "$evidence_docs_file"
if [ "${#public_evidence_docs[@]}" -eq 0 ]; then
    fail "$evidence_docs_file lists no docs"
    exit 1
fi

for doc in "${public_evidence_docs[@]}"; do
    require_pattern "$doc" '<!-- VELLAVETO:EVIDENCE:START -->' "generated evidence block start marker"
    require_pattern "$doc" '<!-- VELLAVETO:EVIDENCE:END -->' "generated evidence block end marker"
done

# Every doc the guard checks must be able to TRIGGER the guard.
#
# .github/workflows/evidence.yml fires on a paths allowlist, not an ignore list,
# so a doc missing from that list is simply never checked by CI: a PR editing
# only that file runs no evidence job at all. This was a live hole -- the two
# docs added to evidence-docs.txt were checked by `make claim-check` but absent
# from the workflow triggers, so the guard did not run on the files it was added
# to protect. It only looked fine because the PR that added it also touched
# README.md and scripts/, which are on the list.
#
# The workflow cannot read evidence-docs.txt at trigger time, so the two lists
# are necessarily separate. This makes them fail loudly when they disagree
# instead of silently going blind.
evidence_workflow="$PROJECT_DIR/.github/workflows/evidence.yml"
if [ ! -f "$evidence_workflow" ]; then
    fail "missing $evidence_workflow"
else
    trigger_paths=()
    while IFS= read -r tp; do
        [ -n "$tp" ] && trigger_paths+=("$tp")
    done < <(sed -n 's/^[[:space:]]*-[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p' "$evidence_workflow")

    # An extraction that yields nothing would make every check below pass by
    # comparing against an empty list -- the exact way a guard goes blind. This
    # script's own first attempt at this comparison did that, so it is asserted.
    if [ "${#trigger_paths[@]}" -eq 0 ]; then
        fail "parsed no trigger paths out of $evidence_workflow (did its structure change?)"
    else
        for doc in "${public_evidence_docs[@]}"; do
            covered=0
            for tp in "${trigger_paths[@]}"; do
                if [ "$tp" = "$doc" ]; then
                    covered=1
                    break
                fi
                # A "dir/**" entry covers anything beneath dir/.
                case "$tp" in
                    */'**')
                        if [ "${doc#"${tp%'**'}"}" != "$doc" ]; then
                            covered=1
                            break
                        fi
                        ;;
                esac
            done
            if [ "$covered" -eq 0 ]; then
                fail "$doc is checked via scripts/evidence-docs.txt but is not in evidence.yml's paths, so editing it alone runs no evidence job"
            fi
        done
    fi
fi

claim_count="$(count_pattern '^### C[0-9]+\.' docs/ASSURANCE_CASE.md)"
scope_count="$(count_pattern '\| \*\*Scope\*\* \|' docs/ASSURANCE_CASE.md)"
reproduce_count="$(count_pattern '\| \*\*Reproduce\*\* \|' docs/ASSURANCE_CASE.md)"
evidence_count="$(count_pattern '\| \*\*(Formal evidence|Test evidence|Benchmark evidence|Evidence)\*\* \|' docs/ASSURANCE_CASE.md)"

if [ "$claim_count" -lt 7 ]; then
    fail "docs/ASSURANCE_CASE.md should contain at least 7 public claim sections"
fi

if [ "$scope_count" -lt "$claim_count" ]; then
    fail "docs/ASSURANCE_CASE.md has $claim_count claims but only $scope_count Scope rows"
fi

if [ "$reproduce_count" -lt "$claim_count" ]; then
    fail "docs/ASSURANCE_CASE.md has $claim_count claims but only $reproduce_count Reproduce rows"
fi

if [ "$evidence_count" -lt "$claim_count" ]; then
    fail "docs/ASSURANCE_CASE.md has $claim_count claims but only $evidence_count Evidence rows"
fi

require_pattern README.md 'ASSURANCE_CASE\.md' "assurance case link"
require_pattern README.md 'make evidence' "evidence reproduction command"
require_pattern docs/ASSURANCE_CASE.md 'make verify' "strict verification reproduction command"
require_pattern formal/README.md 'make evidence' "formal evidence reproduction command"

claim_surfaces=(
    README.md
    docs/ASSURANCE_CASE.md
    formal/README.md
    site/index.html
)

while IFS= read -r file; do
    claim_surfaces+=("$file")
done < <(find site/src/components -maxdepth 1 -type f -name '*.astro' | sort)

stale_patterns=(
    '10,990\+'
    '10,366\+'
    '11\.3k\+'
    '11\.5k\+'
    '9,900\+ tests'
    '11,571'
    '556 SDK'
    '668 Verus'
    '108 Kani'
    '14 TLA'
    '37 Lean'
    '779\+ formally'
    '882\+ formally'
    '767\+ properties'
    '855 properties'
    '682 verified items'
    '116 proof harnesses'
    '82 harnesses'
    '64 properties'
)

for pattern in "${stale_patterns[@]}"; do
    if search_pattern "$pattern" "${claim_surfaces[@]}" >/tmp/vellaveto-claim-check-hits.txt; then
        echo "FAIL: stale unsupported public count matched /$pattern/:" >&2
        cat /tmp/vellaveto-claim-check-hits.txt >&2
        failures=1
    fi
done

rm -f /tmp/vellaveto-claim-check-hits.txt

# The README's cargo-vet exemption count must match supply-chain/config.toml.
#
# This is a self-critical claim -- "all N dependency entries are exemptions,
# nobody has reviewed those crates' source" -- which makes a wrong N worse than
# it looks: the number is the measure of how much is unreviewed. It had already
# drifted, reading 650 in two places while the file held 649, and nothing
# noticed because the count lives in prose rather than in the generated evidence
# block.
#
# The count changes whenever a dependency is added, removed or re-blessed after
# a version bump, so it will drift again unless something checks it. Deriving it
# from the file is the check.
vet_config="$PROJECT_DIR/supply-chain/config.toml"
if [ ! -f "$vet_config" ]; then
    fail "missing $vet_config"
else
    actual_exemptions="$(grep -c '^\[\[exemptions\.' "$vet_config" || true)"

    # A grep that matches nothing would make the comparison below pass against
    # whatever the README happens to say, so the extraction is asserted first.
    if [ -z "$actual_exemptions" ] || [ "$actual_exemptions" -eq 0 ]; then
        fail "parsed no exemption entries out of $vet_config (did its structure change?)"
    else
        claimed="$(grep -oE '\*\*[0-9]+\*\* dependency entries are \*exemptions\*' README.md \
            | grep -oE '[0-9]+' | head -1 || true)"
        if [ -z "$claimed" ]; then
            fail "could not find the cargo-vet exemption count claim in README.md (was it reworded?)"
        elif [ "$claimed" != "$actual_exemptions" ]; then
            fail "README.md claims $claimed cargo-vet exemptions but supply-chain/config.toml holds $actual_exemptions"
        fi
    fi
fi

# The number of built-in PII patterns must match vellaveto-audit/src/pii.rs.
#
# README.md and docs/SECURITY_MODEL.md state it in words, in four places, and it
# had drifted: they said "seven" -- "no file paths" -- after IPv6 and path
# patterns were added, so the docs undersold the Shield and misdescribed what
# the audit log redacts. The audit profile is the full set minus the
# sanitizer-only categories, so that number is derived and checked too.
pii_rs="$PROJECT_DIR/vellaveto-audit/src/pii.rs"
number_word() {
    case "$1" in
        1) echo one ;; 2) echo two ;; 3) echo three ;; 4) echo four ;;
        5) echo five ;; 6) echo six ;; 7) echo seven ;; 8) echo eight ;;
        9) echo nine ;; 10) echo ten ;; 11) echo eleven ;; 12) echo twelve ;;
        *) echo "$1" ;;
    esac
}
if [ ! -f "$pii_rs" ]; then
    fail "missing $pii_rs"
else
    # Pattern names inside all_patterns(): a quoted lowercase name opening a
    # tuple, either on the tuple's first line or on the line after "(".
    pii_total="$(awk '/fn all_patterns\(\)/ {in_fn=1} in_fn && /^    \];/ {exit}
        in_fn && /^[[:space:]]*\(?"[a-z0-9_]+",/ {n++} END {print n+0}' "$pii_rs")"
    sanitizer_only="$(grep -E '^const SANITIZER_ONLY_CATEGORIES' "$pii_rs" \
        | grep -oE '"[a-z0-9_]+"' | wc -l | tr -d ' ')"
    if [ -z "$pii_total" ] || [ "$pii_total" -eq 0 ] || [ -z "$sanitizer_only" ] || [ "$sanitizer_only" -eq 0 ]; then
        fail "parsed no PII patterns out of $pii_rs (did all_patterns() or SANITIZER_ONLY_CATEGORIES change shape?)"
    else
        total_word="$(number_word "$pii_total")"
        audit_word="$(number_word $((pii_total - sanitizer_only)))"
        # check_pii_claim FILE BEFORE AFTER EXPECTED: the word between the two
        # fixed phrases must name the count.
        check_pii_claim() {
            local file="$1" before="$2" after="$3" expected="$4"
            local claimed
            claimed="$(grep -oE "${before}[A-Za-z]+${after}" "$PROJECT_DIR/$file" | head -1 \
                | sed -E "s/^${before}([A-Za-z]+)${after}$/\\1/" || true)"
            if [ -z "$claimed" ]; then
                fail "could not find the PII pattern count claim '${before}N${after}' in $file (was it reworded?)"
            elif [ "$(echo "$claimed" | tr '[:upper:]' '[:lower:]')" != "$expected" ]; then
                fail "$file says '$claimed' PII patterns but vellaveto-audit/src/pii.rs defines $expected"
            fi
        }
        check_pii_claim README.md 'patterns are the ' ' listed above' "$total_word"
        check_pii_claim README.md 'PII detection is ' ' mostly US-centric' "$total_word"
        check_pii_claim README.md '\| ' ' built-in patterns, mostly US-centric' "$total_word"
        check_pii_claim docs/SECURITY_MODEL.md 'the built-in set is ' ' ' "$total_word"
        check_pii_claim docs/SECURITY_MODEL.md 'redaction uses ' ' of the' "$audit_word"
    fi
fi

if [ "$failures" -ne 0 ]; then
    exit 1
fi

echo "Claim evidence anchors checked."
