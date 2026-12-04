"""
Vellaveto SDK type definitions.

These types mirror the Rust types in vellaveto-types for interoperability.
"""

import warnings
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, List, Dict, Any, Tuple


class Verdict(Enum):
    """Policy evaluation verdict."""
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


@dataclass
class Action:
    """
    Represents a tool call action to be evaluated by Vellaveto.

    Attributes:
        tool: The tool name (e.g., "filesystem", "http")
        function: The function being called (e.g., "read_file", "fetch")
        parameters: Tool call parameters as a dictionary
        target_paths: File paths the tool will access (extracted from parameters)
        target_domains: Network domains the tool will access
        resolved_ips: Resolved IP addresses for network targets
    """
    tool: str
    function: Optional[str] = None
    parameters: Dict[str, Any] = field(default_factory=dict)
    target_paths: List[str] = field(default_factory=list)
    target_domains: List[str] = field(default_factory=list)
    resolved_ips: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "tool": self.tool,
            "function": self.function,
            "parameters": self.parameters,
            "target_paths": self.target_paths,
            "target_domains": self.target_domains,
            "resolved_ips": self.resolved_ips,
        }


@dataclass
class EvaluationResult:
    """
    Result of a policy evaluation.

    Attributes:
        verdict: The policy decision (allow, deny, require_approval)
        reason: Human-readable reason for the decision
        policy_id: ID of the policy that matched (if any)
        policy_name: Name of the policy that matched (if any)
        approval_id: Approval ID if verdict is require_approval
        trace: Evaluation trace data (if tracing enabled)
    """
    verdict: Verdict
    reason: Optional[str] = None
    policy_id: Optional[str] = None
    policy_name: Optional[str] = None
    approval_id: Optional[str] = None
    trace: Optional[Dict[str, Any]] = None

    def __post_init__(self) -> None:
        """Normalize direct string construction to the declared Verdict enum."""
        if isinstance(self.verdict, str):
            try:
                self.verdict = Verdict(self.verdict)
            except ValueError:
                self.verdict = Verdict.DENY

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvaluationResult":
        """Create from API response dictionary.

        SECURITY (FIND-SDK-002): Unknown verdict strings are mapped to DENY
        (fail-closed) instead of raising ValueError. A malicious or buggy server
        returning an unrecognized verdict must not crash the client.

        Accepts both wire shapes for ``verdict``. The server's ``Verdict`` is an
        externally tagged serde enum, so what it actually sends is::

            "Allow"
            {"Deny": {"reason": "Path blocked by policy"}}
            {"RequireApproval": {"reason": "needs operator"}}

        The object form used to reach ``str.lower()`` and raise AttributeError,
        which meant every deny and every approval request from a real server
        crashed the client with an error that is not a VellavetoException, so
        callers catching VellavetoException never saw it. The TypeScript, Go and
        Java SDKs already parsed both shapes; this one was missed.

        The nested ``reason`` is recovered too: it is the only place the server
        puts it, so reading only a top-level ``reason`` silently dropped the
        explanation for every denial. Top-level still wins when present, matching
        the other three SDKs.
        """
        # SECURITY (FIND-R99-001): Validate response field types to prevent
        # type confusion from malicious/buggy servers. Non-string values for
        # string fields are discarded (fail-closed) rather than propagated.
        def _str_or_none(val: Any) -> Optional[str]:
            return val if isinstance(val, str) else None

        verdict, nested_reason = cls._parse_verdict(data.get("verdict"))

        raw_trace = data.get("trace")
        trace = raw_trace if isinstance(raw_trace, dict) else None

        return cls(
            verdict=verdict,
            reason=_str_or_none(data.get("reason")) or nested_reason,
            policy_id=_str_or_none(data.get("policy_id")),
            policy_name=_str_or_none(data.get("policy_name")),
            approval_id=_str_or_none(data.get("approval_id")),
            trace=trace,
        )

    # Externally tagged serde variant names, mapped to this SDK's enum. Keys are
    # matched exactly as the server emits them; the string form is matched
    # case-insensitively because the server sends "Allow", not "allow".
    _VERDICT_TAGS = {
        "allow": Verdict.ALLOW,
        "deny": Verdict.DENY,
        "require_approval": Verdict.REQUIRE_APPROVAL,
        "requireapproval": Verdict.REQUIRE_APPROVAL,
    }

    @classmethod
    def _parse_verdict(cls, raw: Any) -> Tuple[Verdict, Optional[str]]:
        """Resolve a wire verdict to (verdict, nested_reason).

        Fail-closed in every branch that does not positively identify a verdict:
        an unknown string, an unknown tag, a list, a number and None all give
        DENY. That is the direction a security client must fail in, and it is
        what the other three SDKs do.
        """
        if isinstance(raw, str):
            return cls._VERDICT_TAGS.get(raw.strip().lower(), Verdict.DENY), None

        if isinstance(raw, dict):
            # An externally tagged enum carries EXACTLY one key. Anything else is
            # not something the server can produce, so it is refused rather than
            # resolved: picking a winner out of {"Allow": {}, "Deny": {...}} hands
            # a hostile or compromised server an Allow, and dict order would decide
            # which. Siblings had the same hole in three different flavours -- Go
            # iterated a map (random order), TypeScript tested "Allow" first, Java
            # took the first Jackson field -- so all four now require one key.
            if len(raw) != 1:
                return Verdict.DENY, None
            tag, payload = next(iter(raw.items()))
            if not isinstance(tag, str):
                return Verdict.DENY, None
            verdict = cls._VERDICT_TAGS.get(tag.strip().lower())
            if verdict is None:
                return Verdict.DENY, None
            reason = None
            if isinstance(payload, dict):
                inner = payload.get("reason")
                if isinstance(inner, str):
                    reason = inner
            return verdict, reason

        return Verdict.DENY, None


def warn_unsent_context_fields(**fields: Any) -> None:
    """Warn when a caller supplied a context field that is no longer sent.

    ``session_id``, ``call_chain`` and ``metadata`` are refused by the server's
    ``EvaluationContext`` (``deny_unknown_fields``, and ``call_chain`` holds
    structured entries rather than strings), so the SDK stopped sending them.
    Used by ``EvaluationContext.to_dict`` and by every framework integration that
    accepts these as constructor arguments, so the message is the same wherever a
    caller meets it.

    Only values a caller actually supplied are reported: an integration's own
    internal bookkeeping must never make a user see a warning about something
    they did not do. Falsy values (None, empty list, empty dict) count as unset.
    """
    ignored = [name for name, value in fields.items() if value]
    if ignored:
        warnings.warn(
            "EvaluationContext field(s) %s are not sent: the Vellaveto server is "
            "stateless and refuses them. They are deprecated and will be removed "
            "in a future major version." % ", ".join(ignored),
            FutureWarning,
            # helper -> to_dict()/__init__ -> the caller's own line
            stacklevel=3,
        )


@dataclass
class EvaluationContext:
    """
    Context for policy evaluation.

    Attributes:
        agent_id: Agent identifier for agent-specific policies. When the request
            carries a bearer token the server derives the agent identity from the
            token and keeps this value only as a note.
        tenant_id: Tenant identifier. Sent, but the server takes the tenant from
            its own middleware and does not trust this value.
        session_id: Deprecated and not sent. See below.
        call_chain: Deprecated and not sent. See below.
        metadata: Deprecated and not sent. See below.

    ``session_id``, ``call_chain`` and ``metadata`` are kept so existing code
    keeps constructing, but they are no longer put on the wire and setting them
    emits a FutureWarning. The server's evaluate and simulate endpoints are
    stateless: their ``EvaluationContext`` is ``deny_unknown_fields`` with no
    ``session_id`` or ``metadata``, its ``call_chain`` holds structured entries
    rather than strings, and the server discards any client ``call_chain``
    regardless. This class used to serialize all three -- ``session_id: null``
    and ``metadata: {}`` even when unset -- so every request that carried a
    context was refused.
    """
    session_id: Optional[str] = None
    agent_id: Optional[str] = None
    tenant_id: Optional[str] = None
    call_chain: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to the request shape the server accepts.

        Only ``agent_id`` and ``tenant_id`` are emitted, and only when set. A
        default ``EvaluationContext()`` serializes to ``{}``.
        """
        warn_unsent_context_fields(
            session_id=self.session_id,
            call_chain=self.call_chain,
            metadata=self.metadata,
        )

        out: Dict[str, Any] = {}
        if self.agent_id is not None:
            out["agent_id"] = self.agent_id
        if self.tenant_id is not None:
            out["tenant_id"] = self.tenant_id
        return out


@dataclass
class DlpFinding:
    """
    Data Loss Prevention finding.

    Attributes:
        pattern_name: Name of the DLP pattern that matched
        field_path: JSON path where the secret was found
        redacted_value: Redacted version of the matched value
    """
    pattern_name: str
    field_path: str
    redacted_value: Optional[str] = None


@dataclass
class InjectionAlert:
    """
    Prompt injection detection alert.

    Attributes:
        pattern: The injection pattern that matched
        location: Where the injection was detected
        severity: Severity level (low, medium, high)
    """
    pattern: str
    location: str
    severity: str = "medium"


# ── ZK Audit Types (Phase 37) ───────────────────────────────────

@dataclass
class ZkBatchProof:
    """
    A batch ZK proof covering a range of audit entries.

    Attributes:
        proof: Hex-encoded Groth16 proof bytes
        batch_id: Unique batch identifier (UUID)
        entry_range: Inclusive range of entry sequence numbers (start, end)
        merkle_root: Hex-encoded Merkle root at batch end
        first_prev_hash: Hex-encoded prev_hash of first entry (public input)
        final_entry_hash: Hex-encoded entry_hash of last entry (public input)
        created_at: ISO 8601 timestamp when proof was created
        entry_count: Number of entries in the batch
    """
    proof: str
    batch_id: str
    entry_range: tuple
    merkle_root: str
    first_prev_hash: str
    final_entry_hash: str
    created_at: str
    entry_count: int


@dataclass
class ZkVerifyResult:
    """
    Result of verifying a ZK batch proof.

    Attributes:
        valid: Whether the proof is valid
        batch_id: The batch ID that was verified
        entry_range: The entry range that was verified (start, end)
        verified_at: ISO 8601 timestamp when verification was performed
        error: Error message if verification failed
    """
    valid: bool
    batch_id: str
    entry_range: tuple
    verified_at: str
    error: Optional[str] = None


@dataclass
class ZkSchedulerStatus:
    """
    Status of the ZK audit scheduler.

    Attributes:
        active: Whether the batch prover is active
        pending_witnesses: Number of pending witnesses awaiting batch proof
        completed_proofs: Number of completed batch proofs
        last_proved_sequence: Sequence number of the last proved entry
        last_proof_at: ISO 8601 timestamp of the last batch proof
    """
    active: bool
    pending_witnesses: int
    completed_proofs: int
    last_proved_sequence: Optional[int] = None
    last_proof_at: Optional[str] = None
