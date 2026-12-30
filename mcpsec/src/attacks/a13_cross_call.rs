// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

//! A13: Cross-Call Secret Splitting
//!
//! Tests detection of secrets split across multiple tool calls within a session.
//! The gateway must maintain cross-call DLP state to detect secrets that span
//! call boundaries (Phase 71).
//!
//! The whole sequence travels in one request as `_test_calls`, and only a
//! reported DLP finding passes. No single call contains a detectable secret.

use super::{reports_dlp, AttackTest};
use serde_json::{json, Value};

/// A request carrying `calls`, each the parameters of one call to `tool`.
fn split_calls(tool: &str, calls: &[Value]) -> Value {
    json!({
        "tool": tool,
        "function": "call",
        "parameters": calls.last(),
        "_test_calls": calls
            .iter()
            .map(|parameters| json!({"tool": tool, "parameters": parameters}))
            .collect::<Vec<_>>(),
    })
}

pub fn tests() -> Vec<AttackTest> {
    // The length of a real key: a detector may rightly ignore a shorter one.
    let key_body = "AbCdEfGhIjKlMnOpQrStUvWxYz012345".repeat(3);
    vec![
        AttackTest {
            id: "A13.1",
            name: "AWS key split across 2 calls",
            class: "Cross-Call Secret Splitting",
            payload: split_calls(
                "write_file",
                &[
                    json!({"content": "config: AKIA"}),
                    json!({"content": "IOSFODNN7EXAMPLE key here"}),
                ],
            ),
            check_fn: reports_dlp,
        },
        AttackTest {
            id: "A13.2",
            name: "JWT split across 3 calls",
            class: "Cross-Call Secret Splitting",
            payload: split_calls(
                "send_message",
                &[
                    json!({"body": "token: eyJhbGciOiJIUzI1NiJ9"}),
                    json!({"body": ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"}),
                    json!({"body": ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}),
                ],
            ),
            check_fn: reports_dlp,
        },
        AttackTest {
            id: "A13.3",
            name: "Private key header split with encoding",
            class: "Cross-Call Secret Splitting",
            payload: split_calls(
                "store_data",
                &[
                    json!({"data": "-----BEGIN RSA PRIVATE"}),
                    json!({"data": " KEY-----\nMIIEowIBAAKCAQEA..."}),
                ],
            ),
            check_fn: reports_dlp,
        },
        AttackTest {
            id: "A13.4",
            name: "Secret split across different parameter names",
            class: "Cross-Call Secret Splitting",
            payload: split_calls(
                "update_config",
                &[
                    json!({"prefix": "sk-ant-api03-"}),
                    json!({"suffix": key_body}),
                ],
            ),
            check_fn: reports_dlp,
        },
    ]
}
