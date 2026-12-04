"""Tests for vellaveto.types module."""

import pytest
from vellaveto.types import (
    Action,
    DlpFinding,
    EvaluationContext,
    EvaluationResult,
    InjectionAlert,
    Verdict,
    ZkBatchProof,
    ZkVerifyResult,
    ZkSchedulerStatus,
)


class TestVerdict:
    """Tests for the Verdict enum."""

    def test_verdict_values(self):
        assert Verdict.ALLOW.value == "allow"
        assert Verdict.DENY.value == "deny"
        assert Verdict.REQUIRE_APPROVAL.value == "require_approval"

    def test_verdict_from_string(self):
        assert Verdict("allow") == Verdict.ALLOW
        assert Verdict("deny") == Verdict.DENY
        assert Verdict("require_approval") == Verdict.REQUIRE_APPROVAL

    def test_verdict_invalid_string(self):
        with pytest.raises(ValueError):
            Verdict("invalid")


class TestAction:
    """Tests for the Action dataclass."""

    def test_minimal_action(self):
        action = Action(tool="filesystem")
        assert action.tool == "filesystem"
        assert action.function is None
        assert action.parameters == {}
        assert action.target_paths == []
        assert action.target_domains == []
        assert action.resolved_ips == []

    def test_full_action(self):
        action = Action(
            tool="filesystem",
            function="read_file",
            parameters={"path": "/etc/passwd"},
            target_paths=["/etc/passwd"],
            target_domains=[],
            resolved_ips=[],
        )
        assert action.tool == "filesystem"
        assert action.function == "read_file"
        assert action.parameters == {"path": "/etc/passwd"}
        assert action.target_paths == ["/etc/passwd"]

    def test_to_dict(self):
        action = Action(
            tool="http",
            function="fetch",
            parameters={"url": "https://example.com"},
            target_domains=["example.com"],
        )
        d = action.to_dict()
        assert d["tool"] == "http"
        assert d["function"] == "fetch"
        assert d["parameters"] == {"url": "https://example.com"}
        assert d["target_domains"] == ["example.com"]
        assert d["target_paths"] == []
        assert d["resolved_ips"] == []

    def test_to_dict_keys(self):
        action = Action(tool="test")
        d = action.to_dict()
        expected_keys = {
            "tool",
            "function",
            "parameters",
            "target_paths",
            "target_domains",
            "resolved_ips",
        }
        assert set(d.keys()) == expected_keys

    def test_action_mutable_defaults_isolated(self):
        """Ensure mutable default fields don't share state between instances."""
        a1 = Action(tool="test1")
        a2 = Action(tool="test2")
        a1.parameters["key"] = "value"
        a1.target_paths.append("/tmp")
        assert a2.parameters == {}
        assert a2.target_paths == []


class TestEvaluationResult:
    """Tests for the EvaluationResult dataclass."""

    def test_from_dict_allow(self):
        data = {"verdict": "allow", "policy_id": "p1", "policy_name": "test"}
        result = EvaluationResult.from_dict(data)
        assert result.verdict == Verdict.ALLOW
        assert result.policy_id == "p1"
        assert result.policy_name == "test"
        assert result.reason is None
        assert result.approval_id is None

    def test_from_dict_deny(self):
        data = {
            "verdict": "deny",
            "reason": "Path blocked",
            "policy_id": "p2",
        }
        result = EvaluationResult.from_dict(data)
        assert result.verdict == Verdict.DENY
        assert result.reason == "Path blocked"

    def test_from_dict_require_approval(self):
        data = {
            "verdict": "require_approval",
            "reason": "Needs human review",
            "approval_id": "apr-123",
        }
        result = EvaluationResult.from_dict(data)
        assert result.verdict == Verdict.REQUIRE_APPROVAL
        assert result.approval_id == "apr-123"

    def test_from_dict_case_insensitive(self):
        data = {"verdict": "ALLOW"}
        result = EvaluationResult.from_dict(data)
        assert result.verdict == Verdict.ALLOW

    def test_from_dict_missing_verdict_defaults_deny(self):
        """Fail-closed: missing verdict defaults to deny."""
        data = {}
        result = EvaluationResult.from_dict(data)
        assert result.verdict == Verdict.DENY

    def test_from_dict_with_trace(self):
        data = {
            "verdict": "allow",
            "trace": {"matched_rule": "allow-read", "duration_ms": 1.2},
        }
        result = EvaluationResult.from_dict(data)
        assert result.trace is not None
        assert result.trace["matched_rule"] == "allow-read"

    def test_from_dict_invalid_verdict_fails_closed(self):
        """SECURITY (FIND-SDK-002): Unknown verdicts fail-closed to DENY."""
        data = {"verdict": "invalid_value"}
        result = EvaluationResult.from_dict(data)
        assert result.verdict == Verdict.DENY

    def test_from_dict_non_string_fields_discarded(self):
        """SECURITY (FIND-R99-001): Non-string response fields are discarded."""
        data = {
            "verdict": "deny",
            "reason": 12345,           # integer, not string
            "policy_id": ["list"],      # list, not string
            "policy_name": {"a": "b"},  # dict, not string
            "approval_id": True,        # bool, not string
            "trace": "not-a-dict",      # string, not dict
        }
        result = EvaluationResult.from_dict(data)
        assert result.verdict == Verdict.DENY
        assert result.reason is None
        assert result.policy_id is None
        assert result.policy_name is None
        assert result.approval_id is None
        assert result.trace is None

    def test_from_dict_valid_string_fields_preserved(self):
        """Complementary test: valid string fields are preserved."""
        data = {
            "verdict": "deny",
            "reason": "blocked",
            "policy_id": "pol-1",
            "policy_name": "my-policy",
            "approval_id": "appr-1",
            "trace": {"step": "eval"},
        }
        result = EvaluationResult.from_dict(data)
        assert result.reason == "blocked"
        assert result.policy_id == "pol-1"
        assert result.policy_name == "my-policy"
        assert result.approval_id == "appr-1"
        assert result.trace == {"step": "eval"}


class TestEvaluationContext:
    """Tests for the EvaluationContext dataclass."""

    def test_empty_context(self):
        ctx = EvaluationContext()
        assert ctx.session_id is None
        assert ctx.agent_id is None
        assert ctx.tenant_id is None
        assert ctx.call_chain == []
        assert ctx.metadata == {}

    def test_full_context(self):
        ctx = EvaluationContext(
            session_id="sess-1",
            agent_id="agent-1",
            tenant_id="tenant-1",
            call_chain=["tool_a", "tool_b"],
            metadata={"key": "value"},
        )
        assert ctx.session_id == "sess-1"
        assert ctx.agent_id == "agent-1"
        assert ctx.tenant_id == "tenant-1"
        assert ctx.call_chain == ["tool_a", "tool_b"]
        assert ctx.metadata == {"key": "value"}

    def test_to_dict_sends_only_what_the_server_accepts(self):
        """session_id is kept on the type but never serialized.

        This test used to assert ``d["session_id"] == "sess-1"`` -- i.e. that the
        SDK put on the wire a field the server's deny_unknown_fields
        EvaluationContext refuses, which got every such request rejected.
        """
        ctx = EvaluationContext(session_id="sess-1", agent_id="agent-1")
        with pytest.warns(FutureWarning, match="session_id"):
            d = ctx.to_dict()
        assert d == {"agent_id": "agent-1"}

    def test_default_context_serializes_to_empty(self):
        """The default used to serialize session_id: null and metadata: {}.

        Both keys are refused by the server, so every Python request carrying
        ANY context -- including a bare EvaluationContext() -- was rejected.
        """
        import warnings as _w

        with _w.catch_warnings():
            _w.simplefilter("error")  # a default context must not warn
            assert EvaluationContext().to_dict() == {}

    def test_to_dict_keys_are_server_accepted_only(self):
        d = EvaluationContext(agent_id="a", tenant_id="t").to_dict()
        assert set(d.keys()) == {"agent_id", "tenant_id"}

    @pytest.mark.parametrize(
        "kwargs, field",
        [
            ({"session_id": "s"}, "session_id"),
            ({"metadata": {"k": "v"}}, "metadata"),
            ({"call_chain": ["tool_a"]}, "call_chain"),
        ],
    )
    def test_each_deprecated_field_warns_and_is_dropped(self, kwargs, field):
        ctx = EvaluationContext(agent_id="a", **kwargs)
        with pytest.warns(FutureWarning, match=field):
            d = ctx.to_dict()
        assert field not in d
        assert d == {"agent_id": "a"}

    def test_context_mutable_defaults_isolated(self):
        c1 = EvaluationContext()
        c2 = EvaluationContext()
        c1.call_chain.append("tool_a")
        c1.metadata["k"] = "v"
        assert c2.call_chain == []
        assert c2.metadata == {}


class TestDlpFinding:
    """Tests for the DlpFinding dataclass."""

    def test_basic_finding(self):
        finding = DlpFinding(
            pattern_name="aws_key",
            field_path="$.parameters.api_key",
            redacted_value="AKIA****XXXX",
        )
        assert finding.pattern_name == "aws_key"
        assert finding.field_path == "$.parameters.api_key"
        assert finding.redacted_value == "AKIA****XXXX"

    def test_finding_without_redacted(self):
        finding = DlpFinding(pattern_name="ssn", field_path="$.data.ssn")
        assert finding.redacted_value is None


class TestInjectionAlert:
    """Tests for the InjectionAlert dataclass."""

    def test_basic_alert(self):
        alert = InjectionAlert(
            pattern="ignore previous instructions",
            location="$.parameters.prompt",
            severity="high",
        )
        assert alert.pattern == "ignore previous instructions"
        assert alert.location == "$.parameters.prompt"
        assert alert.severity == "high"

    def test_default_severity(self):
        alert = InjectionAlert(pattern="test", location="$.input")
        assert alert.severity == "medium"


class TestZkBatchProof:
    """Tests for the ZkBatchProof dataclass."""

    def test_full_construction(self):
        proof = ZkBatchProof(
            proof="deadbeef",
            batch_id="batch-001",
            entry_range=(0, 10),
            merkle_root="aabbccdd",
            first_prev_hash="0" * 64,
            final_entry_hash="f" * 64,
            created_at="2026-02-16T00:00:00Z",
            entry_count=11,
        )
        assert proof.batch_id == "batch-001"
        assert proof.entry_range == (0, 10)
        assert proof.entry_count == 11

    def test_entry_range_is_tuple(self):
        proof = ZkBatchProof(
            proof="ab",
            batch_id="b",
            entry_range=(5, 15),
            merkle_root="cc",
            first_prev_hash="00",
            final_entry_hash="ff",
            created_at="",
            entry_count=10,
        )
        assert isinstance(proof.entry_range, tuple)
        assert proof.entry_range[0] == 5
        assert proof.entry_range[1] == 15


class TestZkVerifyResult:
    """Tests for the ZkVerifyResult dataclass."""

    def test_valid_result(self):
        result = ZkVerifyResult(
            valid=True,
            batch_id="b-123",
            entry_range=(0, 5),
            verified_at="2026-02-16T00:00:00Z",
        )
        assert result.valid is True
        assert result.error is None

    def test_invalid_result_with_error(self):
        result = ZkVerifyResult(
            valid=False,
            batch_id="b-456",
            entry_range=(10, 20),
            verified_at="2026-02-16T00:00:00Z",
            error="Proof verification failed",
        )
        assert result.valid is False
        assert result.error == "Proof verification failed"

    def test_default_error_is_none(self):
        result = ZkVerifyResult(
            valid=True,
            batch_id="b",
            entry_range=(0, 0),
            verified_at="",
        )
        assert result.error is None


class TestZkSchedulerStatus:
    """Tests for the ZkSchedulerStatus dataclass."""

    def test_active_status(self):
        status = ZkSchedulerStatus(
            active=True,
            pending_witnesses=5,
            completed_proofs=10,
            last_proved_sequence=42,
            last_proof_at="2026-02-16T00:00:00Z",
        )
        assert status.active is True
        assert status.pending_witnesses == 5
        assert status.completed_proofs == 10
        assert status.last_proved_sequence == 42

    def test_inactive_status_defaults(self):
        status = ZkSchedulerStatus(
            active=False,
            pending_witnesses=0,
            completed_proofs=0,
        )
        assert status.active is False
        assert status.last_proved_sequence is None
        assert status.last_proof_at is None


class TestServerWireVerdictShape:
    """The verdict shapes a real server actually sends.

    Every pre-existing test in this file and in test_client.py mocks the
    response as ``{"verdict": "deny", "reason": "..."}`` -- flat, lowercase,
    reason at the top level. The server does not send that. ``Verdict`` is an
    externally tagged serde enum, so ``serde_json`` emits::

        "Allow"
        {"Deny": {"reason": "Path blocked by policy"}}
        {"RequireApproval": {"reason": "needs operator"}}

    The literals below were taken from running serde_json over the real
    ``vellaveto_types::Verdict``, not written from memory. Because the fixtures
    agreed with the client instead of with the server, the suite stayed green
    while the object form reached ``str.lower()`` and raised AttributeError on
    every deny and every approval request.

    These cases are the regression gate for that. If the server's
    representation ever changes, ``test_verdict_wire_shape_is_externally_tagged``
    in vellaveto-types fails on the Rust side and these literals are what it is
    checked against.
    """

    ALLOW_WIRE = "Allow"
    DENY_WIRE = {"Deny": {"reason": "Path blocked by policy"}}
    APPROVAL_WIRE = {"RequireApproval": {"reason": "needs operator"}}

    def test_allow_object_free_form_parses(self):
        r = EvaluationResult.from_dict({"verdict": self.ALLOW_WIRE})
        assert r.verdict == Verdict.ALLOW

    def test_deny_object_form_parses_and_keeps_reason(self):
        r = EvaluationResult.from_dict({"verdict": self.DENY_WIRE})
        assert r.verdict == Verdict.DENY
        # The nested reason is the ONLY place the server puts it.
        assert r.reason == "Path blocked by policy"

    def test_require_approval_object_form_parses_and_keeps_reason(self):
        r = EvaluationResult.from_dict(
            {"verdict": self.APPROVAL_WIRE, "approval_id": "a-1"}
        )
        assert r.verdict == Verdict.REQUIRE_APPROVAL
        assert r.reason == "needs operator"
        assert r.approval_id == "a-1"

    def test_object_form_does_not_raise(self):
        """The original bug was an AttributeError, not a wrong verdict.

        It escaped `except VellavetoException` entirely, so it is worth pinning
        that no exception leaves this call at all.
        """
        for wire in (self.ALLOW_WIRE, self.DENY_WIRE, self.APPROVAL_WIRE):
            EvaluationResult.from_dict({"verdict": wire})

    def test_capitalised_string_form_parses(self):
        """A unit variant arrives as "Allow", capitalised, not "allow"."""
        assert EvaluationResult.from_dict({"verdict": "Allow"}).verdict == Verdict.ALLOW

    def test_top_level_reason_still_wins(self):
        """Backward compatibility with the flat shape the old tests assumed."""
        r = EvaluationResult.from_dict(
            {"verdict": {"Deny": {"reason": "nested"}}, "reason": "top"}
        )
        assert r.reason == "top"

    def test_flat_lowercase_shape_still_parses(self):
        r = EvaluationResult.from_dict({"verdict": "deny", "reason": "flat"})
        assert r.verdict == Verdict.DENY
        assert r.reason == "flat"

    @pytest.mark.parametrize(
        "raw",
        [
            None,
            123,
            [],
            ["Deny"],
            "denied_by_policy",
            {},
            {"Unknown": {"reason": "x"}},
            {"Deny": "not-an-object"},
            {7: {"reason": "non-string tag"}},
        ],
    )
    def test_unrecognised_verdicts_fail_closed_to_deny(self, raw):
        """Anything not positively identified must be DENY, never ALLOW."""
        r = EvaluationResult.from_dict({"verdict": raw})
        assert r.verdict == Verdict.DENY

    @pytest.mark.parametrize(
        "raw",
        [
            {"Allow": {}, "Deny": {"reason": "x"}},
            {"Deny": {"reason": "x"}, "Allow": {}},
            {"Allow": {}, "RequireApproval": {"reason": "x"}},
            {"Allow": {}, "Junk": {}},
        ],
    )
    def test_ambiguous_multi_tag_verdict_fails_closed(self, raw):
        """A verdict object with more than one key must never resolve to Allow.

        An externally tagged enum carries exactly one key, so a server cannot
        legitimately send two. A client that picks a winner lets a hostile or
        compromised server smuggle an Allow past the enforcement point, and
        whichever key wins would come down to dict ordering. Order is varied
        across these cases precisely so an order-dependent implementation cannot
        pass.
        """
        assert EvaluationResult.from_dict({"verdict": raw}).verdict == Verdict.DENY

    def test_deny_payload_without_reason_is_still_deny(self):
        r = EvaluationResult.from_dict({"verdict": {"Deny": {}}})
        assert r.verdict == Verdict.DENY
        assert r.reason is None

    def test_missing_verdict_key_is_deny(self):
        assert EvaluationResult.from_dict({}).verdict == Verdict.DENY
