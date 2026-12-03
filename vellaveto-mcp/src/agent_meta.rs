// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE-BSL-1.1 file at the root of this repository.
//
// Change Date: Three years from the date of publication of this version.
// Change License: MPL-2.0

//! Agent identity carried in an MCP message's `_meta`: the claimed agent id and
//! the fingerprint components. Shared by the stdio relay and the HTTP proxy so
//! the shadow-agent and deputy checks read the same fields on every transport.
//!
//! Everything here is self-reported by the client. Where a transport has an
//! authenticated identity (OAuth), it should take precedence.

use serde_json::Value;
use vellaveto_types::AgentFingerprint;

/// The `_meta` object of a JSON-RPC message, top-level or under `params`.
pub fn rpc_meta(msg: &Value) -> Option<&Value> {
    msg.get("_meta")
        .or_else(|| msg.get("params").and_then(|p| p.get("_meta")))
}

/// Extract agent fingerprint from MCP message `_meta` field.
///
/// MCP 2025-11-25 allows clients to include identity information in `_meta`.
/// This extracts fingerprint components if present.
pub fn fingerprint_from_meta(msg: &Value) -> AgentFingerprint {
    let meta = rpc_meta(msg);

    AgentFingerprint {
        jwt_sub: meta
            .and_then(|m| m.get("agent_id"))
            .or_else(|| meta.and_then(|m| m.get("agentId")))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        jwt_iss: meta
            .and_then(|m| m.get("issuer"))
            .or_else(|| meta.and_then(|m| m.get("iss")))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        client_id: meta
            .and_then(|m| m.get("client_id"))
            .or_else(|| meta.and_then(|m| m.get("clientId")))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        ip_hash: None, // Not available in stdio proxy
    }
}

/// Extract claimed agent ID from MCP message.
///
/// SECURITY (FIND-R136-004): Length-capped and control-char-filtered to
/// prevent log injection and unbounded memory from malicious `_meta.agent_id`.
pub fn claimed_agent_id(msg: &Value) -> Option<String> {
    /// Maximum length for a claimed agent ID from `_meta`.
    /// Matches `MAX_ENV_AGENT_ID_LENGTH` in relay.rs.
    const MAX_CLAIMED_AGENT_ID_LEN: usize = 256;

    let meta = rpc_meta(msg)?;
    let raw = meta
        .get("agent_id")
        .or_else(|| meta.get("agentId"))
        .and_then(|v| v.as_str())?;

    if raw.len() > MAX_CLAIMED_AGENT_ID_LEN {
        tracing::warn!(
            len = raw.len(),
            max = MAX_CLAIMED_AGENT_ID_LEN,
            "claimed agent_id in _meta exceeds maximum length — ignoring"
        );
        return None;
    }
    if vellaveto_types::has_dangerous_chars(raw) {
        tracing::warn!(
            "claimed agent_id in _meta contains control or Unicode format characters — ignoring"
        );
        return None;
    }
    Some(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_fingerprint_from_meta_reads_params_meta_both_spellings() {
        let msg = json!({"params": {"_meta": {"agentId": "a", "iss": "i", "clientId": "c"}}});
        let fp = fingerprint_from_meta(&msg);
        assert_eq!(fp.jwt_sub.as_deref(), Some("a"));
        assert_eq!(fp.jwt_iss.as_deref(), Some("i"));
        assert_eq!(fp.client_id.as_deref(), Some("c"));
        assert!(fp.ip_hash.is_none());
    }

    #[test]
    fn test_claimed_agent_id_rejects_oversized_and_control_chars() {
        let ok = json!({"params": {"_meta": {"agent_id": "billing"}}});
        assert_eq!(claimed_agent_id(&ok).as_deref(), Some("billing"));
        let long = json!({"params": {"_meta": {"agent_id": "x".repeat(257)}}});
        assert!(claimed_agent_id(&long).is_none());
        let ctrl = json!({"params": {"_meta": {"agent_id": "bill\u{200b}ing"}}});
        assert!(claimed_agent_id(&ctrl).is_none());
        assert!(claimed_agent_id(&json!({"params": {}})).is_none());
    }
}
