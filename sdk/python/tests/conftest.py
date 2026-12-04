"""Shared test fixtures for vellaveto SDK tests."""

import sys
from pathlib import Path

import warnings

import pytest

# Ensure the vellaveto package is importable from the sdk/python directory
sdk_path = Path(__file__).parent.parent
if str(sdk_path) not in sys.path:
    sys.path.insert(0, str(sdk_path))


# The only EvaluationContext keys the server accepts from a client. Its
# EvaluationContext is deny_unknown_fields, and anything else -- session_id,
# metadata, a list-of-strings call_chain -- gets the whole request refused.
SERVER_ACCEPTED_CONTEXT_KEYS = {"agent_id", "tenant_id"}


def _assert_context_wire_safe(ctx):
    """Assert a context an integration built is something the server accepts.

    Also asserts that serializing it raises no warning. Integrations build their
    contexts from agent_id and tenant_id only, so a FutureWarning here would mean
    an integration leaked a deprecated field into a context of its own making --
    and a user would see a warning about something they did not do.
    """
    assert ctx is not None, "integration passed no context"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        wire = ctx.to_dict()
    assert not caught, f"integration-built context raised {[str(w.message) for w in caught]}"
    assert set(wire) <= SERVER_ACCEPTED_CONTEXT_KEYS, f"refused keys on the wire: {set(wire) - SERVER_ACCEPTED_CONTEXT_KEYS}"
    return wire


@pytest.fixture
def wire_safe():
    """Checker for contexts handed to the client; see _assert_context_wire_safe."""
    return _assert_context_wire_safe


def assert_request_context_wire_safe(body):
    """Same contract, checked on a captured HTTP request body."""
    ctx = body.get("context", {})
    assert set(ctx) <= SERVER_ACCEPTED_CONTEXT_KEYS, f"refused keys on the wire: {set(ctx) - SERVER_ACCEPTED_CONTEXT_KEYS}"
    return ctx
