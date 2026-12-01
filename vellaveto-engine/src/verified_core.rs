// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

//! Verified core verdict computation.
//!
//! This module contains the pure verdict computation logic that is verified
//! by Verus (deductive, all inputs) and tested by Kani (bounded model checking).
//!
//! The key abstraction is [`ResolvedMatch`]: the unverified wrapper code resolves
//! whether each policy matches the action (String operations, glob matching,
//! Unicode normalization, HashMap lookups) and produces a `Vec<ResolvedMatch>`.
//! This module computes the verdict from that Vec using pure logic — no String,
//! no HashMap, no serde, no glob.
//!
//! # Verification Properties (V1-V8)
//!
//! | ID | Property | Meaning |
//! |----|----------|---------|
//! | V1 | Fail-closed empty | Empty input → Deny |
//! | V2 | Fail-closed no match | All `!matched` → Deny |
//! | V3 | Allow requires match | Allow → ∃ matching Allow policy with no override |
//! | V4 | Rule override forces Deny | Path/network/IP override on first match → Deny |
//! | V5 | Totality | Function always terminates |
//! | V6 | Priority ordering | Higher-priority match wins (requires sorted input) |
//! | V7 | Deny-dominance at equal priority | Deny beats Allow at same priority (sorted) |
//! | V8 | Conditional pass-through | Unfired condition → evaluation continues |
//!
//! # Trust Boundary
//!
//! The wrapper (unverified) builds `Vec<ResolvedMatch>` from the action and policies.
//! The core (verified) computes the verdict from that Vec. The trust boundary is:
//! "the wrapper correctly resolves matches; the core correctly computes verdicts."
//!
//! See `docs/TRUSTED_COMPUTING_BASE.md` for the full trust model.
//! See `formal/verus/verified_core.rs` for the Verus-annotated version with specs.

/// The result of the core verdict computation.
///
/// This enum mirrors `Verdict` but without String payloads — the verified core
/// determines the verdict *kind*, and the caller attaches the reason string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictKind {
    /// Action is allowed.
    Allow,
    /// Action is denied.
    Deny,
    /// Action requires human approval.
    RequireApproval,
}

impl VerdictKind {
    /// Returns true if this verdict is Deny.
    #[inline]
    pub fn is_deny(self) -> bool {
        matches!(self, VerdictKind::Deny)
    }

    /// Returns true if this verdict is Allow.
    #[inline]
    pub fn is_allow(self) -> bool {
        matches!(self, VerdictKind::Allow)
    }
}

/// A pre-resolved policy match with all verdict-relevant information.
///
/// The unverified wrapper produces this struct from the action and a compiled
/// policy. The verified core consumes it. No String, HashMap, glob, or serde
/// operations are needed to compute the verdict from this struct.
///
/// # Fields
///
/// - `matched`: Whether the policy's tool/function pattern matched the action.
/// - `is_deny`: Whether the policy type is `Deny`.
/// - `is_conditional`: Whether the policy type is `Conditional`.
/// - `priority`: The policy's priority (higher = evaluated first).
/// - `rule_override_deny`: Whether path/network/IP rules forced a Deny.
/// - `context_deny`: Whether context conditions produced a Deny.
/// - `require_approval`: Whether the policy requires human approval.
/// - `condition_fired`: For Conditional policies, whether any constraint matched.
/// - `condition_verdict`: The verdict from the fired constraint (if any).
/// - `on_no_match_continue`: For Conditional policies, whether to skip to next
///   policy when no constraints fire (vs. implicit Allow).
/// - `all_constraints_skipped`: For Conditional policies, whether every constraint
///   was skipped due to missing parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMatch {
    /// Whether the policy's tool/function pattern matched the action.
    pub matched: bool,
    /// Whether the policy type is `Deny`.
    pub is_deny: bool,
    /// Whether the policy type is `Conditional`.
    pub is_conditional: bool,
    /// Policy priority (higher = evaluated first in sorted order).
    pub priority: u32,
    /// Whether path/network/IP rules forced a Deny on this policy.
    pub rule_override_deny: bool,
    /// Whether context conditions produced a Deny.
    pub context_deny: bool,
    /// Whether the policy requires human approval (Conditional with require_approval).
    pub require_approval: bool,
    /// For Conditional policies: whether any constraint fired.
    pub condition_fired: bool,
    /// For Conditional policies: the verdict from the fired constraint.
    pub condition_verdict: VerdictKind,
    /// For Conditional policies: skip to next policy when no constraint fires.
    pub on_no_match_continue: bool,
    /// For Conditional policies: all constraints were skipped (missing params).
    pub all_constraints_skipped: bool,
}

/// Outcome of verdict computation.
///
/// `Decided(VerdictKind)` means a final verdict was reached.
/// `Continue` means a Conditional policy with `on_no_match="continue"` had
/// no constraints fire, and the evaluation loop should try the next policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictOutcome {
    /// A final verdict was reached.
    Decided(VerdictKind),
    /// No verdict from this policy — continue to the next one.
    Continue,
}

/// Compute the verdict for a single resolved policy match.
///
/// This is the innermost verdict decision function. Given a fully-resolved
/// match, it determines whether the match produces a verdict or should be
/// skipped (Continue).
///
/// # Properties (per-policy)
///
/// - V4: `rule_override_deny == true` → `Decided(Deny)`
/// - V3: `Allow` only when `!is_deny && !rule_override_deny && !context_deny`
/// - V8: Conditional with unfired condition + `on_no_match_continue` → `Continue`
#[inline]
#[must_use = "security verdicts must not be discarded"]
pub fn compute_single_verdict(rm: &ResolvedMatch) -> VerdictOutcome {
    if !rm.matched {
        return VerdictOutcome::Continue;
    }

    // V4: Rule override denials checked first (path/network/IP)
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
        // Require approval takes precedence
        if rm.require_approval {
            return VerdictOutcome::Decided(VerdictKind::RequireApproval);
        }

        // All constraints skipped (missing params) → fail-closed
        if rm.all_constraints_skipped {
            if rm.on_no_match_continue {
                return VerdictOutcome::Continue;
            }
            return VerdictOutcome::Decided(VerdictKind::Deny);
        }

        if rm.condition_fired {
            return VerdictOutcome::Decided(rm.condition_verdict);
        }

        // V8: No constraint fired — continue or implicit Allow
        if rm.on_no_match_continue {
            return VerdictOutcome::Continue;
        }
        return VerdictOutcome::Decided(VerdictKind::Allow);
    }

    // Allow policy — V3
    VerdictOutcome::Decided(VerdictKind::Allow)
}

/// Compute the final verdict from a sequence of resolved policy matches.
///
/// The matches are expected to be in priority order (highest priority first,
/// deny-first at equal priority). This function implements first-match-wins:
/// it returns the first `Decided` verdict, or `Deny` if no policy produces one.
///
/// # Properties (V1-V8)
///
/// - **V1 (S1):** Empty `resolved` → Deny
/// - **V2 (S1):** All `!matched` → Deny
/// - **V3 (S5):** Allow → ∃ matching Allow policy with no override
/// - **V4 (S3/S4):** Rule override on first match → Deny
/// - **V5 (L1):** Always terminates (bounded by `resolved.len()`)
/// - **V6 (S2):** On sorted input, the verdict comes from a decisive policy of
///   maximal priority (Verus `theorem_cert_v6_priority_ordering`)
/// - **V7 (S3):** A matched Deny policy at the top decisive priority forces
///   Deny (Verus `theorem_cert_v7_deny_dominance`)
/// - **V8:** Conditional with unfired condition → skipped to next policy
#[must_use = "security verdicts must not be discarded"]
pub fn compute_verdict(resolved: &[ResolvedMatch]) -> VerdictKind {
    // V1: Empty → Deny
    // V5: Loop bounded by resolved.len()
    for rm in resolved {
        match compute_single_verdict(rm) {
            VerdictOutcome::Decided(kind) => return kind,
            VerdictOutcome::Continue => continue,
        }
    }
    // V2: No match produced a verdict → Deny (fail-closed)
    VerdictKind::Deny
}

#[cfg(test)]
mod verus_spec_differential {
    //! Differential binding for `PARITY-HAND-1` (see
    //! `formal/ASSUMPTION_REGISTRY.md`).
    //!
    //! Verus proves `exec == spec` for `formal/verus/verified_core.rs`.
    //! The transcriptions below restate that `spec` and assert it agrees with
    //! the shipped function. Symbol parity cannot see this:
    //! `check-verus-parity.sh` greps for names.
    //!
    //! TOTAL discharge for `compute_single_verdict`: `ResolvedMatch` carries
    //! nine booleans and a three-valued `condition_verdict`, so all 1,536
    //! inhabitants of the domain the spec reads are enumerated. `priority` is
    //! the tenth field and the spec does not read it; the enumeration varies
    //! it anyway so that a production version which *did* read it would be
    //! caught.
    //!
    //! `compute_verdict` is BOUNDED: every single-element list is checked
    //! against the full domain, then all lists of length 0..=4 drawn from one
    //! representative per outcome. That covers the two properties the kernel
    //! exists for — first decided verdict wins, and an empty or
    //! all-Continue list denies.
    //!
    //! Keep each transcription in step with the kernel; if it drifts, the
    //! assumption returns silently.

    use super::*;

    // The kernel keeps `rule_override_deny`, `context_deny` and `is_deny` as
    // three separate branches even though each yields `Deny`, because each is a
    // distinct policy reason and their order is part of what V4 establishes.
    // Collapsing them into one condition — which is what clippy suggests —
    // would make this transcription structurally different from the kernel and
    // defeat the comparison it exists to make.
    #[allow(clippy::if_same_then_else)]
    fn spec_single_verdict(rm: &ResolvedMatch) -> VerdictOutcome {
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

    fn spec_compute_verdict_from(resolved: &[ResolvedMatch], start: usize) -> VerdictKind {
        if start >= resolved.len() {
            VerdictKind::Deny
        } else {
            match spec_single_verdict(&resolved[start]) {
                VerdictOutcome::Decided(kind) => kind,
                VerdictOutcome::Continue => spec_compute_verdict_from(resolved, start + 1),
            }
        }
    }

    const VERDICTS: [VerdictKind; 3] = [
        VerdictKind::Allow,
        VerdictKind::Deny,
        VerdictKind::RequireApproval,
    ];

    /// Every `ResolvedMatch` the spec can distinguish, at one `priority`.
    fn enumerate_matches(priority: u32) -> Vec<ResolvedMatch> {
        let mut out = Vec::with_capacity(1536);
        for bits in 0u16..512 {
            let f = |i: u16| bits & (1 << i) != 0;
            for condition_verdict in VERDICTS {
                out.push(ResolvedMatch {
                    matched: f(0),
                    is_deny: f(1),
                    is_conditional: f(2),
                    priority,
                    rule_override_deny: f(3),
                    context_deny: f(4),
                    require_approval: f(5),
                    condition_fired: f(6),
                    condition_verdict,
                    on_no_match_continue: f(7),
                    all_constraints_skipped: f(8),
                });
            }
        }
        out
    }

    #[test]
    fn test_compute_single_verdict_matches_verus_spec_total_domain() {
        for priority in [0u32, 7, u32::MAX] {
            let all = enumerate_matches(priority);
            assert_eq!(all.len(), 1536, "enumeration collapsed");
            for rm in &all {
                assert_eq!(
                    compute_single_verdict(rm),
                    spec_single_verdict(rm),
                    "PARITY-HAND-1: compute_single_verdict disagrees for {rm:?}"
                );
            }
        }
    }

    #[test]
    fn test_compute_verdict_matches_verus_spec() {
        // Empty input must deny — the fail-closed base case.
        assert_eq!(
            compute_verdict(&[]),
            spec_compute_verdict_from(&[], 0),
            "PARITY-HAND-1: compute_verdict disagrees on the empty list"
        );

        // Every single-element list, over the full single-verdict domain.
        let all = enumerate_matches(1);
        for rm in &all {
            let list = [rm.clone()];
            assert_eq!(
                compute_verdict(&list),
                spec_compute_verdict_from(&list, 0),
                "PARITY-HAND-1: compute_verdict disagrees on [{rm:?}]"
            );
        }

        // One representative per outcome, over all lists of length 0..=4, so
        // ordering and the all-Continue case are both exercised.
        let reps: Vec<ResolvedMatch> = {
            let mut seen_continue = None;
            let mut seen: Vec<(VerdictKind, ResolvedMatch)> = Vec::new();
            for rm in &all {
                match spec_single_verdict(rm) {
                    VerdictOutcome::Continue => {
                        if seen_continue.is_none() {
                            seen_continue = Some(rm.clone());
                        }
                    }
                    VerdictOutcome::Decided(kind) => {
                        if !seen.iter().any(|(k, _)| *k == kind) {
                            seen.push((kind, rm.clone()));
                        }
                    }
                }
            }
            let mut reps: Vec<ResolvedMatch> = seen_continue.into_iter().collect();
            reps.extend(seen.into_iter().map(|(_, rm)| rm));
            reps
        };
        assert_eq!(reps.len(), 4, "expected one representative per outcome");

        let mut frontier: Vec<Vec<ResolvedMatch>> = vec![Vec::new()];
        let mut checked = 0usize;
        for _ in 0..4 {
            let mut next = Vec::new();
            for prefix in &frontier {
                for rep in &reps {
                    let mut list = prefix.clone();
                    list.push(rep.clone());
                    assert_eq!(
                        compute_verdict(&list),
                        spec_compute_verdict_from(&list, 0),
                        "PARITY-HAND-1: compute_verdict disagrees on {list:?}"
                    );
                    checked += 1;
                    next.push(list);
                }
            }
            frontier = next;
        }
        assert_eq!(checked, 4 + 16 + 64 + 256, "enumeration collapsed");
    }

    #[test]
    fn test_spec_oracle_can_reject() {
        // The two properties this kernel exists for.
        assert_eq!(spec_compute_verdict_from(&[], 0), VerdictKind::Deny);
        let unmatched = ResolvedMatch {
            matched: false,
            is_deny: false,
            is_conditional: false,
            priority: 0,
            rule_override_deny: false,
            context_deny: false,
            require_approval: false,
            condition_fired: false,
            condition_verdict: VerdictKind::Allow,
            on_no_match_continue: false,
            all_constraints_skipped: false,
        };
        // A list that never decides still denies.
        assert_eq!(
            spec_compute_verdict_from(&[unmatched.clone(), unmatched.clone()], 0),
            VerdictKind::Deny
        );
        // A rule override denies even when the policy type would allow.
        let overridden = ResolvedMatch {
            matched: true,
            rule_override_deny: true,
            ..unmatched
        };
        assert_eq!(
            spec_single_verdict(&overridden),
            VerdictOutcome::Decided(VerdictKind::Deny)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow_policy(priority: u32) -> ResolvedMatch {
        ResolvedMatch {
            matched: true,
            is_deny: false,
            is_conditional: false,
            priority,
            rule_override_deny: false,
            context_deny: false,
            require_approval: false,
            condition_fired: false,
            condition_verdict: VerdictKind::Deny,
            on_no_match_continue: false,
            all_constraints_skipped: false,
        }
    }

    fn deny_policy(priority: u32) -> ResolvedMatch {
        ResolvedMatch {
            matched: true,
            is_deny: true,
            is_conditional: false,
            priority,
            rule_override_deny: false,
            context_deny: false,
            require_approval: false,
            condition_fired: false,
            condition_verdict: VerdictKind::Deny,
            on_no_match_continue: false,
            all_constraints_skipped: false,
        }
    }

    fn unmatched_policy(priority: u32) -> ResolvedMatch {
        ResolvedMatch {
            matched: false,
            is_deny: false,
            is_conditional: false,
            priority,
            rule_override_deny: false,
            context_deny: false,
            require_approval: false,
            condition_fired: false,
            condition_verdict: VerdictKind::Deny,
            on_no_match_continue: false,
            all_constraints_skipped: false,
        }
    }

    fn conditional_continue(priority: u32) -> ResolvedMatch {
        ResolvedMatch {
            matched: true,
            is_deny: false,
            is_conditional: true,
            priority,
            rule_override_deny: false,
            context_deny: false,
            require_approval: false,
            condition_fired: false,
            condition_verdict: VerdictKind::Deny,
            on_no_match_continue: true,
            all_constraints_skipped: false,
        }
    }

    fn conditional_fired_allow(priority: u32) -> ResolvedMatch {
        ResolvedMatch {
            matched: true,
            is_deny: false,
            is_conditional: true,
            priority,
            rule_override_deny: false,
            context_deny: false,
            require_approval: false,
            condition_fired: true,
            condition_verdict: VerdictKind::Allow,
            on_no_match_continue: false,
            all_constraints_skipped: false,
        }
    }

    fn conditional_fired_deny(priority: u32) -> ResolvedMatch {
        ResolvedMatch {
            matched: true,
            is_deny: false,
            is_conditional: true,
            priority,
            rule_override_deny: false,
            context_deny: false,
            require_approval: false,
            condition_fired: true,
            condition_verdict: VerdictKind::Deny,
            on_no_match_continue: false,
            all_constraints_skipped: false,
        }
    }

    // === V1: Empty → Deny ===

    #[test]
    fn test_v1_empty_produces_deny() {
        assert_eq!(compute_verdict(&[]), VerdictKind::Deny);
    }

    // === V2: All unmatched → Deny ===

    #[test]
    fn test_v2_all_unmatched_produces_deny() {
        let resolved = vec![unmatched_policy(100), unmatched_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    // === V3: Allow requires matching Allow policy ===

    #[test]
    fn test_v3_allow_from_allow_policy() {
        let resolved = vec![allow_policy(100)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    #[test]
    fn test_v3_allow_not_from_deny_policy() {
        let resolved = vec![deny_policy(100)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_v3_allow_not_from_rule_override() {
        let mut rm = allow_policy(100);
        rm.rule_override_deny = true;
        assert_eq!(compute_verdict(&[rm]), VerdictKind::Deny);
    }

    #[test]
    fn test_v3_allow_not_from_context_deny() {
        let mut rm = allow_policy(100);
        rm.context_deny = true;
        assert_eq!(compute_verdict(&[rm]), VerdictKind::Deny);
    }

    // === V4: Rule override → Deny ===

    #[test]
    fn test_v4_rule_override_forces_deny() {
        let mut rm = allow_policy(100);
        rm.rule_override_deny = true;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::Deny)
        );
    }

    #[test]
    fn test_v4_rule_override_on_deny_policy() {
        let mut rm = deny_policy(100);
        rm.rule_override_deny = true;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::Deny)
        );
    }

    #[test]
    fn test_v4_rule_override_on_conditional() {
        let mut rm = conditional_fired_allow(100);
        rm.rule_override_deny = true;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::Deny)
        );
    }

    // === V5: Totality (always terminates) ===
    // Implicitly tested by all tests completing.

    // === V6: Priority ordering (first-match-wins in sorted order) ===

    #[test]
    fn test_v6_higher_priority_deny_wins() {
        // Sorted: deny(100) before allow(50)
        let resolved = vec![deny_policy(100), allow_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_v6_higher_priority_allow_wins() {
        // Sorted: allow(100) before deny(50)
        let resolved = vec![allow_policy(100), deny_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    // === V7: Deny-dominance at equal priority ===

    #[test]
    fn test_v7_deny_before_allow_at_equal_priority() {
        // When sorted correctly: deny(100) before allow(100) at same priority
        let resolved = vec![deny_policy(100), allow_policy(100)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    // === V8: Conditional pass-through ===

    #[test]
    fn test_v8_conditional_continue_skips_to_next() {
        assert_eq!(
            compute_single_verdict(&conditional_continue(100)),
            VerdictOutcome::Continue,
        );
    }

    #[test]
    fn test_v8_conditional_continue_then_allow() {
        let resolved = vec![conditional_continue(100), allow_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    #[test]
    fn test_v8_conditional_continue_then_deny() {
        let resolved = vec![conditional_continue(100), deny_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_v8_all_conditional_continue_produces_deny() {
        let resolved = vec![conditional_continue(100), conditional_continue(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    // === Conditional constraint fired ===

    #[test]
    fn test_conditional_fired_allow() {
        let resolved = vec![conditional_fired_allow(100)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    #[test]
    fn test_conditional_fired_deny() {
        let resolved = vec![conditional_fired_deny(100)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    // === Conditional without on_no_match_continue: implicit Allow ===

    #[test]
    fn test_conditional_no_fire_no_continue_implicit_allow() {
        let mut rm = conditional_continue(100);
        rm.on_no_match_continue = false;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::Allow),
        );
    }

    // === Require approval ===

    #[test]
    fn test_require_approval_verdict() {
        let mut rm = conditional_continue(100);
        rm.require_approval = true;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::RequireApproval),
        );
    }

    // === All constraints skipped (fail-closed) ===

    #[test]
    fn test_all_constraints_skipped_continue() {
        let mut rm = conditional_continue(100);
        rm.all_constraints_skipped = true;
        assert_eq!(compute_single_verdict(&rm), VerdictOutcome::Continue,);
    }

    #[test]
    fn test_all_constraints_skipped_no_continue_deny() {
        let mut rm = conditional_continue(100);
        rm.all_constraints_skipped = true;
        rm.on_no_match_continue = false;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::Deny),
        );
    }

    // === Context deny ===

    #[test]
    fn test_context_deny_overrides_allow() {
        let mut rm = allow_policy(100);
        rm.context_deny = true;
        assert_eq!(compute_verdict(&[rm]), VerdictKind::Deny);
    }

    #[test]
    fn test_context_deny_on_conditional_overrides_fired_allow() {
        let mut rm = conditional_fired_allow(100);
        rm.context_deny = true;
        assert_eq!(compute_verdict(&[rm]), VerdictKind::Deny);
    }

    // === Mixed sequences ===

    #[test]
    fn test_mixed_unmatched_then_allow() {
        let resolved = vec![unmatched_policy(200), allow_policy(100)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    #[test]
    fn test_mixed_continue_then_continue_then_deny() {
        let resolved = vec![
            conditional_continue(100),
            conditional_continue(90),
            deny_policy(80),
        ];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_conditional_fired_require_approval() {
        let mut rm = conditional_continue(100);
        rm.condition_fired = true;
        rm.condition_verdict = VerdictKind::RequireApproval;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::RequireApproval),
        );
    }

    #[test]
    fn test_rule_override_before_context_deny() {
        let mut rm = allow_policy(100);
        rm.rule_override_deny = true;
        rm.context_deny = true;
        // Rule override checked first
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::Deny),
        );
    }

    // === Complex multi-policy scenarios ===

    #[test]
    fn test_many_unmatched_then_conditional_fired_allow() {
        let resolved = vec![
            unmatched_policy(200),
            unmatched_policy(150),
            unmatched_policy(100),
            conditional_fired_allow(50),
        ];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    #[test]
    fn test_conditional_chain_with_fired_deny_at_end() {
        let resolved = vec![
            conditional_continue(100),
            conditional_continue(90),
            conditional_continue(80),
            conditional_fired_deny(70),
        ];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_rule_override_on_first_match_skips_later_allow() {
        let mut overridden = allow_policy(100);
        overridden.rule_override_deny = true;
        let resolved = vec![overridden, allow_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_context_deny_on_first_match_skips_later_allow() {
        let mut ctx_deny = allow_policy(100);
        ctx_deny.context_deny = true;
        let resolved = vec![ctx_deny, allow_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_require_approval_in_conditional_chain() {
        let mut approval = conditional_continue(90);
        approval.require_approval = true;
        let resolved = vec![conditional_continue(100), approval];
        assert_eq!(compute_verdict(&resolved), VerdictKind::RequireApproval);
    }

    #[test]
    fn test_mixed_unmatched_continue_deny() {
        let resolved = vec![
            unmatched_policy(200),
            conditional_continue(150),
            unmatched_policy(100),
            deny_policy(50),
        ];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_all_constraints_skipped_in_chain_then_allow() {
        let mut skipped = conditional_continue(100);
        skipped.all_constraints_skipped = true;
        let resolved = vec![skipped, allow_policy(50)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    #[test]
    fn test_all_constraints_skipped_no_continue_in_chain() {
        let mut skipped = conditional_continue(100);
        skipped.all_constraints_skipped = true;
        skipped.on_no_match_continue = false;
        let resolved = vec![skipped, allow_policy(50)];
        // Fail-closed: all_constraints_skipped + no continue = Deny
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_single_unmatched_produces_deny() {
        let resolved = vec![unmatched_policy(100)];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_conditional_implicit_allow_when_no_continue() {
        let mut rm = conditional_continue(100);
        rm.on_no_match_continue = false;
        // No constraint fired, no continue → implicit Allow
        let resolved = vec![rm];
        assert_eq!(compute_verdict(&resolved), VerdictKind::Allow);
    }

    #[test]
    fn test_large_policy_set_first_match_deny() {
        let mut resolved: Vec<ResolvedMatch> = (0..50).map(|i| unmatched_policy(200 - i)).collect();
        resolved.push(deny_policy(100));
        // Add some more unmatched after
        for i in 0..20 {
            resolved.push(unmatched_policy(50 - i));
        }
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_large_policy_set_all_unmatched() {
        let resolved: Vec<ResolvedMatch> = (0..100).map(|i| unmatched_policy(200 - i)).collect();
        assert_eq!(compute_verdict(&resolved), VerdictKind::Deny);
    }

    #[test]
    fn test_conditional_fired_deny_verdict_from_constraint() {
        let mut rm = conditional_continue(100);
        rm.condition_fired = true;
        rm.condition_verdict = VerdictKind::Deny;
        assert_eq!(
            compute_single_verdict(&rm),
            VerdictOutcome::Decided(VerdictKind::Deny),
        );
    }
}
