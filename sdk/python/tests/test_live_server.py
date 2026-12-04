"""Contract tests against a real Vellaveto server.

Every other test in this suite mocks HTTP, so it can only show that the SDK
agrees with itself. That is how the SDK shipped an ``AttributeError`` on every
deny, and a request context the server refused with 422, while green.

These tests drive the public client against a running server, with the
expectations in ``sdk/contract/live-cases.json`` that the Go, TypeScript and
Java SDKs read too. CI starts the server in the ``sdk-live-contract`` workflow.

Set ``VELLAVETO_LIVE_URL`` (and ``VELLAVETO_API_KEY``) to run them. Without
it they skip, unless ``VELLAVETO_LIVE_REQUIRED=1``, in which case they fail:
a gate that can skip silently is no gate.
"""

import json
import os
from pathlib import Path
from typing import Any, Dict

import pytest

from vellaveto.client import VellavetoClient
from vellaveto.types import EvaluationContext, Verdict

LIVE_URL = os.environ.get("VELLAVETO_LIVE_URL", "")
REQUIRED = os.environ.get("VELLAVETO_LIVE_REQUIRED") == "1"
CASES_PATH = Path(__file__).resolve().parents[2] / "contract" / "live-cases.json"

if not LIVE_URL:
    if REQUIRED:
        raise RuntimeError(
            "VELLAVETO_LIVE_REQUIRED=1 but VELLAVETO_LIVE_URL is not set"
        )
    pytest.skip("VELLAVETO_LIVE_URL not set", allow_module_level=True)

CASES: Dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def client():
    c = VellavetoClient(url=LIVE_URL, api_key=os.environ.get("VELLAVETO_API_KEY"))
    try:
        # Unreachable is a failure here, never a skip.
        assert c.health()["status"] == "ok"
        yield c
    finally:
        c.close()


@pytest.mark.parametrize("case", CASES["evaluate"], ids=lambda c: c["name"])
def test_evaluate(client, case):
    action = case["action"]
    ctx = case.get("context")
    result = client.evaluate(
        tool=action["tool"],
        function=action["function"],
        parameters=action["parameters"],
        context=EvaluationContext(**ctx) if ctx else None,
    )
    assert result.verdict == Verdict(case["verdict"])
    if "reason_contains" in case:
        assert result.reason and case["reason_contains"] in result.reason
    if case.get("approval_id"):
        assert result.approval_id


def test_pending_approvals_include_the_one_just_created(client):
    case = next(c for c in CASES["evaluate"] if c.get("approval_id"))
    a = case["action"]
    created = client.evaluate(
        tool=a["tool"], function=a["function"], parameters=a["parameters"]
    )
    pending = client.get_pending_approvals()
    assert isinstance(pending, list)
    assert created.approval_id in {p.get("id") for p in pending}


def test_list_policies(client):
    policies = client.list_policies()
    assert len(policies) == CASES["policies"]["count"]
    by_name = {p["name"]: p["policy_type"] for p in policies}
    for name, variant in CASES["policies"]["types"].items():
        pt = by_name[name]
        # Python returns the server's JSON untouched: a bare variant name, or
        # a single-key object for a variant carrying data.
        assert pt == variant or (isinstance(pt, dict) and list(pt) == [variant])


def test_reload_policies(client):
    assert client.reload_policies()["reloaded"] == CASES["reload"]["count"]
