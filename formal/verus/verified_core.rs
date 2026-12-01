// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

//! Verus-verified core verdict computation.
//!
//! This file is the formally verified version of
//! `vellaveto-engine/src/verified_core.rs`. It uses Verus annotations
//! (preconditions, postconditions, loop invariants) to prove properties
//! V1-V8 on the actual Rust code for ALL possible inputs.
//!
//! To verify: `~/verus/verus-bin/verus-x86-linux/verus formal/verus/verified_core.rs`
//!
//! The executable code (inside `verus!` block) is identical in behavior
//! to the production version. Verus erases all ghost/proof annotations,
//! producing standard Rust.
//!
//! # Trust Boundary
//!
//! This file proves that `compute_verdict` and `compute_single_verdict`
//! satisfy properties V1-V8 for ALL possible `ResolvedMatch` inputs.
//!
//! V6 (priority ordering) and V7 (deny-dominance) are stated over the
//! UNSORTED policy set by the CERT-V6/CERT-V7 composition theorems below.
//! They take the sort's contract (output is a permutation of the input and
//! is sorted) as a hypothesis, so the only obligation left on the sort is
//! that contract — checked by Kani K18 — and no assumption is added to the
//! trusted base. CERT-PROD shows production's three-key order (with its id
//! tie-breaker) meets the contract.
//! The wrapper code that *produces* `ResolvedMatch` from policies and
//! actions is not verified here — it is verified by Kani (bounded) and
//! tested by 10,000+ unit tests.

#[path = "assumptions.rs"]
mod assumptions;

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

/// The result of the core verdict computation.
#[derive(Structural, PartialEq, Eq, Clone, Copy)]
pub enum VerdictKind {
    Allow,
    Deny,
    RequireApproval,
}

/// A pre-resolved policy match with all verdict-relevant information.
pub struct ResolvedMatch {
    pub matched: bool,
    pub is_deny: bool,
    pub is_conditional: bool,
    pub priority: u32,
    pub rule_override_deny: bool,
    pub context_deny: bool,
    pub require_approval: bool,
    pub condition_fired: bool,
    pub condition_verdict: VerdictKind,
    pub on_no_match_continue: bool,
    pub all_constraints_skipped: bool,
}

/// Outcome of verdict computation for a single policy.
#[derive(Structural, PartialEq, Eq)]
pub enum VerdictOutcome {
    Decided(VerdictKind),
    Continue,
}

/// Spec-mode version of single-verdict computation for use in invariants.
pub open spec fn spec_single_verdict(rm: &ResolvedMatch) -> VerdictOutcome {
    if !rm.matched {
        VerdictOutcome::Continue
    } else if rm.rule_override_deny {
        VerdictOutcome::Decided(VerdictKind::Deny)
    } else if rm.context_deny {
        VerdictOutcome::Decided(VerdictKind::Deny)
    } else if rm.is_deny {
        VerdictOutcome::Decided(VerdictKind::Deny)
    } else if rm.is_conditional {
        if rm.require_approval {
            VerdictOutcome::Decided(VerdictKind::RequireApproval)
        } else if rm.all_constraints_skipped {
            if rm.on_no_match_continue {
                VerdictOutcome::Continue
            } else {
                VerdictOutcome::Decided(VerdictKind::Deny)
            }
        } else if rm.condition_fired {
            VerdictOutcome::Decided(rm.condition_verdict)
        } else if rm.on_no_match_continue {
            VerdictOutcome::Continue
        } else {
            VerdictOutcome::Decided(VerdictKind::Allow)
        }
    } else {
        VerdictOutcome::Decided(VerdictKind::Allow)
    }
}

/// Compute the verdict for a single resolved policy match.
///
/// Properties proven for ALL possible inputs:
/// - V4: rule_override_deny && matched -> Decided(Deny)
/// - V3: Allow -> matched && !is_deny && !rule_override_deny && !context_deny
/// - V8: is_conditional && !condition_fired && on_no_match_continue -> Continue
/// - Exec matches spec: result == spec_single_verdict(rm)
pub fn compute_single_verdict(rm: &ResolvedMatch) -> (result: VerdictOutcome)
    ensures
        // Exec matches spec (master postcondition)
        result == spec_single_verdict(rm),

        // V4: Rule override on a matched policy always produces Deny
        (rm.matched && rm.rule_override_deny) ==>
            result == VerdictOutcome::Decided(VerdictKind::Deny),

        // Context deny on a matched policy always produces Deny
        (rm.matched && !rm.rule_override_deny && rm.context_deny) ==>
            result == VerdictOutcome::Decided(VerdictKind::Deny),

        // V3: Allow requires matching, non-deny, non-override, non-context-deny
        result == VerdictOutcome::Decided(VerdictKind::Allow) ==>
            rm.matched
            && !rm.is_deny
            && !rm.rule_override_deny
            && !rm.context_deny,

        // Deny policy always produces Deny (when matched, no override/context)
        (rm.matched && !rm.rule_override_deny && !rm.context_deny && rm.is_deny) ==>
            result == VerdictOutcome::Decided(VerdictKind::Deny),

        // V8: Conditional with on_no_match_continue and no fire -> Continue
        (rm.matched && !rm.rule_override_deny && !rm.context_deny
         && !rm.is_deny && rm.is_conditional && !rm.require_approval
         && !rm.all_constraints_skipped && !rm.condition_fired
         && rm.on_no_match_continue) ==>
            result == VerdictOutcome::Continue,

        // Unmatched policy always produces Continue
        !rm.matched ==> result == VerdictOutcome::Continue,
{
    if !rm.matched {
        return VerdictOutcome::Continue;
    }

    // V4: Rule override denials checked first
    if rm.rule_override_deny {
        return VerdictOutcome::Decided(VerdictKind::Deny);
    }

    // Context condition denials checked next
    if rm.context_deny {
        return VerdictOutcome::Decided(VerdictKind::Deny);
    }

    // Policy type dispatch
    if rm.is_deny {
        return VerdictOutcome::Decided(VerdictKind::Deny);
    }

    if rm.is_conditional {
        if rm.require_approval {
            return VerdictOutcome::Decided(VerdictKind::RequireApproval);
        }

        if rm.all_constraints_skipped {
            if rm.on_no_match_continue {
                return VerdictOutcome::Continue;
            }
            return VerdictOutcome::Decided(VerdictKind::Deny);
        }

        if rm.condition_fired {
            return VerdictOutcome::Decided(rm.condition_verdict);
        }

        if rm.on_no_match_continue {
            return VerdictOutcome::Continue;
        }
        return VerdictOutcome::Decided(VerdictKind::Allow);
    }

    // Allow policy
    VerdictOutcome::Decided(VerdictKind::Allow)
}

/// Spec-mode version of multi-policy verdict computation.
pub open spec fn spec_compute_verdict(resolved: &Vec<ResolvedMatch>) -> VerdictKind
    decreases resolved.len(),
{
    spec_compute_verdict_from(resolved, 0)
}

/// Spec helper: compute verdict starting from index `start`.
pub open spec fn spec_compute_verdict_from(
    resolved: &Vec<ResolvedMatch>,
    start: int,
) -> VerdictKind
    decreases resolved.len() - start,
{
    if start >= resolved.len() {
        VerdictKind::Deny
    } else {
        let outcome = spec_single_verdict(&resolved[start]);
        match outcome {
            VerdictOutcome::Decided(kind) => kind,
            VerdictOutcome::Continue => spec_compute_verdict_from(resolved, start + 1),
        }
    }
}

/// Compute the final verdict from a sequence of resolved policy matches.
///
/// Properties proven for ALL possible inputs:
/// - V1 (S1): Empty -> Deny
/// - V2 (S1): All unmatched -> Deny
/// - V3 (S5): Allow -> exists matching Allow policy with no override
/// - V5 (L1): Always terminates (bounded by resolved.len())
#[verifier::when_used_as_spec(spec_compute_verdict)]
pub fn compute_verdict(resolved: &Vec<ResolvedMatch>) -> (result: VerdictKind)
    ensures
        // Master: exec matches spec
        result == spec_compute_verdict(resolved),

        // V1: Empty input -> Deny
        resolved.len() == 0 ==> result == VerdictKind::Deny,

        // V2: All unmatched -> Deny
        (forall|i: int| 0 <= i < resolved.len()
            ==> !(#[trigger] resolved[i]).matched)
            ==> result == VerdictKind::Deny,

        // V3: Allow -> exists a matching non-deny, non-override, non-context-deny policy
        result == VerdictKind::Allow ==> exists|i: int|
            0 <= i < resolved.len()
            && (#[trigger] resolved[i]).matched
            && !resolved[i].is_deny
            && !resolved[i].rule_override_deny
            && !resolved[i].context_deny,
{
    let mut idx: usize = 0;
    // V5: Loop terminates -- idx strictly increases, bounded by resolved.len()
    while idx < resolved.len()
        invariant
            0 <= idx <= resolved.len(),
            // All previous policies produced Continue (using spec fn)
            forall|j: int| #![auto] 0 <= j < idx as int ==>
                spec_single_verdict(&resolved[j])
                    == VerdictOutcome::Continue,
            // Spec equivalence: result so far matches spec starting from idx
            spec_compute_verdict(resolved)
                == spec_compute_verdict_from(resolved, idx as int),
        decreases resolved.len() - idx,
    {
        let outcome = compute_single_verdict(&resolved[idx]);
        match outcome {
            VerdictOutcome::Decided(kind) => { return kind; }
            VerdictOutcome::Continue => { idx = idx + 1; }
        }
    }
    // V1, V2: No policy produced a verdict -> Deny (fail-closed)
    VerdictKind::Deny
}

// === Proof lemmas ===

/// Lemma helper: spec_compute_verdict_from returns Deny when first matched
/// policy at `idx` has rule_override_deny and all earlier are Continue.
pub proof fn lemma_first_match_override_is_deny(
    resolved: &Vec<ResolvedMatch>,
    idx: int,
)
    requires
        0 <= idx < resolved.len(),
        resolved[idx].matched,
        resolved[idx].rule_override_deny,
        forall|j: int| #![auto] 0 <= j < idx ==>
            spec_single_verdict(&resolved[j])
                == VerdictOutcome::Continue,
    ensures
        spec_compute_verdict(resolved) == VerdictKind::Deny,
    decreases idx,
{
    // Unfold spec_compute_verdict = spec_compute_verdict_from(resolved, 0)
    // then induct: at each step < idx, the outcome is Continue, so we recurse
    if idx > 0 {
        // First element produces Continue, so spec_compute_verdict_from(0)
        // = spec_compute_verdict_from(1), etc.
        assert(spec_single_verdict(&resolved[0]) == VerdictOutcome::Continue);
        // We need to show spec_compute_verdict_from(resolved, 0) ==
        // spec_compute_verdict_from(resolved, 1) == ... == spec_compute_verdict_from(resolved, idx)
        lemma_skip_continues(resolved, 0, idx);
    }
    // At idx, spec_single_verdict produces Decided(Deny)
    assert(spec_single_verdict(&resolved[idx])
        == VerdictOutcome::Decided(VerdictKind::Deny));
}

/// Helper lemma: if all entries from `start` to `end` (exclusive) produce Continue,
/// then spec_compute_verdict_from(start) == spec_compute_verdict_from(end).
proof fn lemma_skip_continues(
    resolved: &Vec<ResolvedMatch>,
    start: int,
    end: int,
)
    requires
        0 <= start <= end <= resolved.len(),
        forall|j: int| #![auto] start <= j < end ==>
            spec_single_verdict(&resolved[j])
                == VerdictOutcome::Continue,
    ensures
        spec_compute_verdict_from(resolved, start)
            == spec_compute_verdict_from(resolved, end),
    decreases end - start,
{
    if start < end {
        // spec_compute_verdict_from(start) unfolds: outcome is Continue
        // so it equals spec_compute_verdict_from(start + 1)
        assert(spec_single_verdict(&resolved[start])
            == VerdictOutcome::Continue);
        lemma_skip_continues(resolved, start + 1, end);
    }
}

/// Lemma: if all entries are unmatched, compute_verdict returns Deny.
pub proof fn lemma_all_unmatched_is_deny(resolved: &Vec<ResolvedMatch>)
    requires
        forall|i: int| 0 <= i < resolved.len()
            ==> !(#[trigger] resolved[i]).matched,
    ensures
        spec_compute_verdict(resolved) == VerdictKind::Deny,
{
    // All unmatched means all produce Continue
    assert forall|i: int| #![auto] 0 <= i < resolved.len()
        implies spec_single_verdict(&resolved[i])
            == VerdictOutcome::Continue
    by {
        // spec_single_verdict on unmatched returns Continue
    };
    lemma_skip_continues(resolved, 0, resolved.len() as int);
    // spec_compute_verdict_from(resolved, resolved.len()) == Deny
}

// === V11-V12: Rule override correctness proofs ===

/// V11: Path block → Deny in final verdict.
///
/// If a policy at index `idx` is matched with rule_override_deny (which is
/// set when path/network/IP rules deny), and all earlier policies produce
/// Continue, then compute_verdict returns Deny.
pub proof fn lemma_path_block_is_deny(
    resolved: &Vec<ResolvedMatch>,
    idx: int,
)
    requires
        0 <= idx < resolved.len(),
        resolved[idx].matched,
        resolved[idx].rule_override_deny,
        forall|j: int| #![auto] 0 <= j < idx ==>
            spec_single_verdict(&resolved[j])
                == VerdictOutcome::Continue,
    ensures
        spec_compute_verdict(resolved) == VerdictKind::Deny,
{
    // Follows directly from lemma_first_match_override_is_deny:
    // rule_override_deny produces Decided(Deny) via spec_single_verdict,
    // and all earlier entries are Continue.
    lemma_first_match_override_is_deny(resolved, idx);
}

/// V12: Network block → Deny in final verdict.
///
/// Identical structure to V11 — network blocks also set rule_override_deny.
/// This lemma demonstrates that the same mechanism handles both path
/// and network denials uniformly.
pub proof fn lemma_network_block_is_deny(
    resolved: &Vec<ResolvedMatch>,
    idx: int,
)
    requires
        0 <= idx < resolved.len(),
        resolved[idx].matched,
        resolved[idx].rule_override_deny,
        forall|j: int| #![auto] 0 <= j < idx ==>
            spec_single_verdict(&resolved[j])
                == VerdictOutcome::Continue,
    ensures
        spec_compute_verdict(resolved) == VerdictKind::Deny,
{
    // Both path and network blocks set rule_override_deny.
    // The proof is structurally identical to V11.
    lemma_first_match_override_is_deny(resolved, idx);
}

/// V11/V12 combined: Any rule override at position idx with all prior
/// Continue → Deny. This covers path, network, and IP rule overrides
/// uniformly since they all set rule_override_deny.
pub proof fn lemma_any_rule_override_is_deny(
    resolved: &Vec<ResolvedMatch>,
    idx: int,
)
    requires
        0 <= idx < resolved.len(),
        resolved[idx].matched,
        resolved[idx].rule_override_deny,
        forall|j: int| #![auto] 0 <= j < idx ==>
            spec_single_verdict(&resolved[j])
                == VerdictOutcome::Continue,
    ensures
        spec_compute_verdict(resolved) == VerdictKind::Deny,
{
    lemma_first_match_override_is_deny(resolved, idx);
}

// === V6-V7: Priority ordering and deny-dominance, stated and proved ===
//
// Until this section existed, V6 and V7 were described as "compositional":
// Kani K18 proved the sort produces `is_sorted` output and this kernel proved
// first-match-wins. But no statement in this file mentioned sortedness or
// priority, so the two halves never met at a stated interface. The lemmas
// below close that:
//
//   V6-FIRST  — on sorted input, the verdict is the outcome of the first
//               decisive policy, and that policy has the maximal priority
//               among all decisive policies.
//   V6        — a policy that is strictly the highest-priority decisive one
//               decides the verdict.
//   V7        — a matched Deny-typed policy at the top decisive priority
//               forces Deny.
//   CERT-V6/V7 — the same two properties stated over the UNSORTED input xs,
//               for ANY ys that is a permutation of xs and is sorted. This is
//               the composition: the only thing it needs from the sort is its
//               contract (permutation + sorted), which is exactly what the
//               Kani side checks. It holds for every sorted permutation, so
//               the ID tie-breaker production adds (and the Kani extraction
//               omits) cannot affect it.
//   CERT-TIEBREAK — sorted under production's three-key comparator
//               (priority desc, deny first, id asc) implies sorted under the
//               two-key order used here.
//   SORT-ADJ  — the adjacent-pair check that `is_sorted` and production's
//               `windows(2)` perform implies the pairwise order used here.

/// A policy outcome that stops evaluation (anything but Continue).
pub open spec fn spec_decisive(rm: ResolvedMatch) -> bool {
    spec_single_verdict(&rm) != VerdictOutcome::Continue
}

/// The verdict kind a decisive policy produces (Deny for Continue, unused).
pub open spec fn spec_outcome_kind(rm: ResolvedMatch) -> VerdictKind {
    match spec_single_verdict(&rm) {
        VerdictOutcome::Decided(kind) => kind,
        VerdictOutcome::Continue => VerdictKind::Deny,
    }
}

/// `a` may be placed before `b`: priority descending, Deny-typed first at
/// equal priority. This is the order `sort_resolved_matches` sorts by.
pub open spec fn spec_precedes(a: ResolvedMatch, b: ResolvedMatch) -> bool {
    a.priority > b.priority
        || (a.priority == b.priority && (a.is_deny || !b.is_deny))
}

/// Pairwise sortedness: every earlier element may precede every later one.
pub open spec fn spec_is_sorted(s: Seq<ResolvedMatch>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < s.len() ==> #[trigger] spec_precedes(s[i], s[j])
}

/// Adjacent sortedness: what `is_sorted` (Kani) and production's
/// `windows(2)` check actually test.
pub open spec fn spec_is_sorted_adjacent(s: Seq<ResolvedMatch>) -> bool {
    forall|i: int| 0 < i < s.len() ==> #[trigger] spec_precedes(s[i - 1], s[i])
}

/// Production's three-key comparator (`sort_policies`): priority desc,
/// Deny-typed first, then ascending policy id (abstracted to a rank).
pub open spec fn spec_precedes_with_id(
    a: ResolvedMatch, a_id: nat, b: ResolvedMatch, b_id: nat,
) -> bool {
    a.priority > b.priority
        || (a.priority == b.priority && a.is_deny && !b.is_deny)
        || (a.priority == b.priority && a.is_deny == b.is_deny && a_id <= b_id)
}

proof fn lemma_precedes_transitive(a: ResolvedMatch, b: ResolvedMatch, c: ResolvedMatch)
    requires
        spec_precedes(a, b),
        spec_precedes(b, c),
    ensures
        spec_precedes(a, c),
{
}

/// SORT-ADJ: adjacent sortedness implies pairwise sortedness.
pub proof fn lemma_adjacent_sorted_implies_sorted(s: Seq<ResolvedMatch>)
    requires
        spec_is_sorted_adjacent(s),
    ensures
        spec_is_sorted(s),
{
    assert forall|i: int, j: int| 0 <= i < j < s.len()
        implies #[trigger] spec_precedes(s[i], s[j])
    by {
        lemma_adjacent_sorted_span(s, i, j);
    };
}

proof fn lemma_adjacent_sorted_span(s: Seq<ResolvedMatch>, i: int, j: int)
    requires
        spec_is_sorted_adjacent(s),
        0 <= i < j < s.len(),
    ensures
        spec_precedes(s[i], s[j]),
    decreases j - i,
{
    assert(spec_precedes(s[j - 1], s[j]));
    if i < j - 1 {
        lemma_adjacent_sorted_span(s, i, j - 1);
        lemma_precedes_transitive(s[i], s[j - 1], s[j]);
    }
}

/// CERT-TIEBREAK: a sequence sorted under production's three-key comparator
/// (with any id ranking) is sorted under the two-key order. So every
/// guarantee proved here for sorted input holds for production's order,
/// whatever the ids are.
pub proof fn lemma_id_tiebreak_refines_sorted(s: Seq<ResolvedMatch>, ids: Seq<nat>)
    requires
        ids.len() == s.len(),
        forall|i: int, j: int| 0 <= i < j < s.len() ==>
            #[trigger] spec_precedes_with_id(s[i], ids[i], s[j], ids[j]),
    ensures
        spec_is_sorted(s),
{
    assert forall|i: int, j: int| 0 <= i < j < s.len()
        implies #[trigger] spec_precedes(s[i], s[j])
    by {
        assert(spec_precedes_with_id(s[i], ids[i], s[j], ids[j]));
    };
}

/// The verdict computed from `start` is the outcome of the first decisive
/// policy at or after `start`, or Deny when there is none.
proof fn lemma_verdict_is_first_decisive(resolved: &Vec<ResolvedMatch>, start: int)
    requires
        0 <= start <= resolved.len(),
    ensures
        (forall|j: int| start <= j < resolved.len() ==> !spec_decisive(#[trigger] resolved@[j]))
            ==> spec_compute_verdict_from(resolved, start) == VerdictKind::Deny,
        (exists|j: int| start <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j]))
            ==> exists|f: int| #![trigger resolved@[f]]
                start <= f < resolved.len()
                && spec_decisive(resolved@[f])
                && spec_outcome_kind(resolved@[f]) == spec_compute_verdict_from(resolved, start)
                && (forall|k: int| start <= k < f ==> !spec_decisive(#[trigger] resolved@[k])),
    decreases resolved.len() - start,
{
    if start < resolved.len() {
        lemma_verdict_is_first_decisive(resolved, start + 1);
        if spec_decisive(resolved@[start]) {
            assert(spec_outcome_kind(resolved@[start])
                == spec_compute_verdict_from(resolved, start));
        } else {
            assert(spec_compute_verdict_from(resolved, start)
                == spec_compute_verdict_from(resolved, start + 1));
            if exists|j: int| start <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j]) {
                let j = choose|j: int| start <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j]);
                assert(j != start);
                assert(start + 1 <= j < resolved.len() && spec_decisive(resolved@[j]));
                let f = choose|f: int| #![trigger resolved@[f]]
                    start + 1 <= f < resolved.len()
                    && spec_decisive(resolved@[f])
                    && spec_outcome_kind(resolved@[f])
                        == spec_compute_verdict_from(resolved, start + 1)
                    && (forall|k: int| start + 1 <= k < f ==> !spec_decisive(#[trigger] resolved@[k]));
                assert forall|k: int| start <= k < f implies !spec_decisive(#[trigger] resolved@[k]) by {
                    if k > start {
                        assert(start + 1 <= k < f);
                    }
                };
            }
        }
    }
}

/// V6-FIRST: on sorted input, either nothing is decisive and the verdict is
/// Deny, or the verdict is the outcome of a decisive policy whose priority
/// is at least that of every decisive policy.
pub proof fn lemma_v6_verdict_from_top_priority(resolved: &Vec<ResolvedMatch>)
    requires
        spec_is_sorted(resolved@),
    ensures
        (forall|j: int| 0 <= j < resolved.len() ==> !spec_decisive(#[trigger] resolved@[j]))
            ==> spec_compute_verdict(resolved) == VerdictKind::Deny,
        (exists|j: int| 0 <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j]))
            ==> exists|f: int| #![trigger resolved@[f]]
                0 <= f < resolved.len()
                && spec_decisive(resolved@[f])
                && spec_outcome_kind(resolved@[f]) == spec_compute_verdict(resolved)
                && (forall|j: int| 0 <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j])
                    ==> resolved@[j].priority <= resolved@[f].priority),
{
    lemma_verdict_is_first_decisive(resolved, 0);
    if exists|j: int| 0 <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j]) {
        let f = choose|f: int| #![trigger resolved@[f]]
            0 <= f < resolved.len()
            && spec_decisive(resolved@[f])
            && spec_outcome_kind(resolved@[f]) == spec_compute_verdict_from(resolved, 0)
            && (forall|k: int| 0 <= k < f ==> !spec_decisive(#[trigger] resolved@[k]));
        assert forall|j: int| 0 <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j])
            implies resolved@[j].priority <= resolved@[f].priority
        by {
            if j != f {
                assert(!(j < f));
                assert(spec_precedes(resolved@[f], resolved@[j]));
            }
        };
    }
}

/// V6: a decisive policy whose priority is strictly higher than every other
/// decisive policy decides the verdict, wherever lower-priority policies sit.
pub proof fn lemma_v6_strict_top_priority_decides(resolved: &Vec<ResolvedMatch>, w: int)
    requires
        spec_is_sorted(resolved@),
        0 <= w < resolved.len(),
        spec_decisive(resolved@[w]),
        forall|j: int| 0 <= j < resolved.len() && j != w && spec_decisive(#[trigger] resolved@[j])
            ==> resolved@[j].priority < resolved@[w].priority,
    ensures
        spec_compute_verdict(resolved) == spec_outcome_kind(resolved@[w]),
{
    lemma_v6_verdict_from_top_priority(resolved);
    let f = choose|f: int| #![trigger resolved@[f]]
        0 <= f < resolved.len()
        && spec_decisive(resolved@[f])
        && spec_outcome_kind(resolved@[f]) == spec_compute_verdict(resolved)
        && (forall|j: int| 0 <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j])
            ==> resolved@[j].priority <= resolved@[f].priority);
    assert(resolved@[w].priority <= resolved@[f].priority);
    assert(f == w);
}

/// V7: if a matched Deny-typed policy has priority at least that of every
/// decisive policy, the verdict is Deny, whatever Allow, Conditional or
/// approval-requiring policies share its priority.
pub proof fn lemma_v7_deny_dominates_at_top_priority(resolved: &Vec<ResolvedMatch>, d: int)
    requires
        spec_is_sorted(resolved@),
        0 <= d < resolved.len(),
        resolved@[d].matched,
        resolved@[d].is_deny,
        forall|j: int| 0 <= j < resolved.len() && spec_decisive(#[trigger] resolved@[j])
            ==> resolved@[j].priority <= resolved@[d].priority,
    ensures
        spec_compute_verdict(resolved) == VerdictKind::Deny,
{
    assert(spec_decisive(resolved@[d]));
    lemma_verdict_is_first_decisive(resolved, 0);
    let f = choose|f: int| #![trigger resolved@[f]]
        0 <= f < resolved.len()
        && spec_decisive(resolved@[f])
        && spec_outcome_kind(resolved@[f]) == spec_compute_verdict_from(resolved, 0)
        && (forall|k: int| 0 <= k < f ==> !spec_decisive(#[trigger] resolved@[k]));
    assert(f <= d);
    if f < d {
        assert(spec_precedes(resolved@[f], resolved@[d]));
    }
    // Same priority as d, and sorted deny-first, so f is Deny-typed and matched.
    assert(resolved@[f].priority == resolved@[d].priority);
    assert(resolved@[f].is_deny);
    assert(resolved@[f].matched);
}

/// The sort's contract, as the composition consumes it: the output is a
/// permutation of the input, and it is sorted.
pub open spec fn spec_sort_contract(xs: Seq<ResolvedMatch>, ys: Seq<ResolvedMatch>) -> bool {
    ys.to_multiset() =~= xs.to_multiset() && spec_is_sorted(ys)
}

proof fn lemma_permutation_same_elements(xs: Seq<ResolvedMatch>, ys: Seq<ResolvedMatch>)
    requires
        ys.to_multiset() =~= xs.to_multiset(),
    ensures
        forall|x: ResolvedMatch| xs.contains(x) <==> #[trigger] ys.contains(x),
{
    xs.to_multiset_ensures();
    ys.to_multiset_ensures();
    assert forall|x: ResolvedMatch| xs.contains(x) <==> #[trigger] ys.contains(x) by {
        assert(xs.to_multiset().count(x) == ys.to_multiset().count(x));
    };
}

/// CERT-V6: end-to-end priority ordering over the UNSORTED policy set.
///
/// For any `xs` and any `ys` satisfying the sort contract, the verdict
/// computed from `ys` is Deny when no policy in `xs` is decisive, and
/// otherwise is the outcome of some decisive policy in `xs` whose priority
/// is maximal among the decisive policies of `xs`.
pub proof fn theorem_cert_v6_priority_ordering(xs: Seq<ResolvedMatch>, ys: &Vec<ResolvedMatch>)
    requires
        spec_sort_contract(xs, ys@),
    ensures
        (forall|x: ResolvedMatch| xs.contains(x) ==> !spec_decisive(x))
            ==> spec_compute_verdict(ys) == VerdictKind::Deny,
        (exists|x: ResolvedMatch| xs.contains(x) && spec_decisive(x))
            ==> exists|w: ResolvedMatch|
                xs.contains(w)
                && spec_decisive(w)
                && spec_outcome_kind(w) == spec_compute_verdict(ys)
                && (forall|x: ResolvedMatch| xs.contains(x) && spec_decisive(x)
                    ==> x.priority <= w.priority),
{
    lemma_permutation_same_elements(xs, ys@);
    lemma_v6_verdict_from_top_priority(ys);
    if forall|x: ResolvedMatch| xs.contains(x) ==> !spec_decisive(x) {
        assert forall|j: int| 0 <= j < ys.len() implies !spec_decisive(#[trigger] ys@[j]) by {
            assert(ys@.contains(ys@[j]));
        };
    }
    if exists|x: ResolvedMatch| xs.contains(x) && spec_decisive(x) {
        let x0 = choose|x: ResolvedMatch| xs.contains(x) && spec_decisive(x);
        assert(ys@.contains(x0));
        let j0 = choose|j: int| 0 <= j < ys@.len() && ys@[j] == x0;
        assert(spec_decisive(ys@[j0]));
        let f = choose|f: int| #![trigger ys@[f]]
            0 <= f < ys.len()
            && spec_decisive(ys@[f])
            && spec_outcome_kind(ys@[f]) == spec_compute_verdict(ys)
            && (forall|j: int| 0 <= j < ys.len() && spec_decisive(#[trigger] ys@[j])
                ==> ys@[j].priority <= ys@[f].priority);
        let w = ys@[f];
        assert(ys@.contains(w));
        assert forall|x: ResolvedMatch| xs.contains(x) && spec_decisive(x)
            implies x.priority <= w.priority
        by {
            assert(ys@.contains(x));
            let j = choose|j: int| 0 <= j < ys@.len() && ys@[j] == x;
            assert(spec_decisive(ys@[j]));
        };
    }
}

/// CERT-V6 (strict form): over the unsorted set, a decisive policy whose
/// priority strictly exceeds every other decisive policy's decides.
pub proof fn theorem_cert_v6_strict_top_priority_decides(
    xs: Seq<ResolvedMatch>,
    ys: &Vec<ResolvedMatch>,
    w: ResolvedMatch,
)
    requires
        spec_sort_contract(xs, ys@),
        xs.contains(w),
        spec_decisive(w),
        forall|x: ResolvedMatch| xs.contains(x) && x != w && spec_decisive(x)
            ==> x.priority < w.priority,
    ensures
        spec_compute_verdict(ys) == spec_outcome_kind(w),
{
    theorem_cert_v6_priority_ordering(xs, ys);
    let v = choose|v: ResolvedMatch|
        xs.contains(v)
        && spec_decisive(v)
        && spec_outcome_kind(v) == spec_compute_verdict(ys)
        && (forall|x: ResolvedMatch| xs.contains(x) && spec_decisive(x)
            ==> x.priority <= v.priority);
    assert(w.priority <= v.priority);
    assert(v == w);
}

/// CERT-V7: end-to-end deny-dominance over the UNSORTED policy set.
///
/// If `xs` contains a matched Deny-typed policy whose priority is at least
/// that of every decisive policy in `xs`, then for any `ys` satisfying the
/// sort contract the verdict is Deny.
pub proof fn theorem_cert_v7_deny_dominance(
    xs: Seq<ResolvedMatch>,
    ys: &Vec<ResolvedMatch>,
    d: ResolvedMatch,
)
    requires
        spec_sort_contract(xs, ys@),
        xs.contains(d),
        d.matched,
        d.is_deny,
        forall|x: ResolvedMatch| xs.contains(x) && spec_decisive(x)
            ==> x.priority <= d.priority,
    ensures
        spec_compute_verdict(ys) == VerdictKind::Deny,
{
    lemma_permutation_same_elements(xs, ys@);
    assert(ys@.contains(d));
    let di = choose|i: int| 0 <= i < ys@.len() && ys@[i] == d;
    assert forall|j: int| 0 <= j < ys.len() && spec_decisive(#[trigger] ys@[j])
        implies ys@[j].priority <= ys@[di].priority
    by {
        assert(ys@.contains(ys@[j]));
    };
    lemma_v7_deny_dominates_at_top_priority(ys, di);
}

/// CERT-PROD: the end-to-end statements apply to production's evaluation
/// order. Production sorts with a three-key comparator (adding an id
/// tie-breaker) and accepts pre-sorted input after an adjacent `windows(2)`
/// check; either way the result is pairwise sorted under the two-key order,
/// so it satisfies `spec_sort_contract` whenever it is a permutation.
pub proof fn theorem_cert_production_order_meets_contract(
    xs: Seq<ResolvedMatch>,
    ys: Seq<ResolvedMatch>,
    ids: Seq<nat>,
)
    requires
        ys.to_multiset() =~= xs.to_multiset(),
        ids.len() == ys.len(),
        forall|i: int| 0 < i < ys.len() ==>
            #[trigger] spec_precedes_with_id(ys[i - 1], ids[i - 1], ys[i], ids[i]),
    ensures
        spec_sort_contract(xs, ys),
{
    assert forall|i: int| 0 < i < ys.len() implies #[trigger] spec_precedes(ys[i - 1], ys[i]) by {
        assert(spec_precedes_with_id(ys[i - 1], ids[i - 1], ys[i], ids[i]));
    };
    lemma_adjacent_sorted_implies_sorted(ys);
}

pub proof fn lemma_named_assumptions_registered_for_this_kernel()
    ensures assumptions::engine_core_kernel_assumptions_registered(),
{
    assumptions::lemma_shared_formal_assumptions_registered();
}

fn main() {}

} // verus!
