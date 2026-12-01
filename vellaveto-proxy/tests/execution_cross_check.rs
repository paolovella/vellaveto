// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

//! Execution ↔ decision cross-check for the stdio relay.
//!
//! The same check as `every_upstream_execution_is_backed_by_exactly_one_allow_*`
//! in `vellaveto-http-proxy/tests/proxy_integration.rs`, over stdio: run the real
//! `vellaveto-proxy` binary in front of a child MCP server that records every
//! line it receives, send it allowed, denied and unknown calls, then compare
//! what the child actually executed with the relay's audit log. Every execution
//! must match exactly one Allow, and no denied call may reach the child.
//!
//! The child is a POSIX shell script, so the test needs `/bin/sh` and `sed`.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_vellaveto-proxy");

/// A child MCP server: appends every line it receives to `$1`, and answers any
/// request carrying a numeric id.
const CHILD_SCRIPT: &str = r#"#!/bin/sh
log="$1"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$log"
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  if [ -n "$id" ]; then
    printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"done"}]}}\n' "$id"
  fi
done
"#;

const POLICY: &str = r#"
[[policies]]
name = "Allow file reads"
tool_pattern = "read_file"
function_pattern = "*"
policy_type = "Allow"
priority = 10
id = "read_file:*"

[[policies]]
name = "Block bash"
tool_pattern = "bash"
function_pattern = "*"
policy_type = "Deny"
priority = 100
id = "bash:*"

[[policies]]
name = "Allow resource reads"
tool_pattern = "resources"
function_pattern = "read"
policy_type = "Allow"
priority = 10
id = "resources:read"
"#;

fn scratch_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "vellaveto-stdio-xcheck-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn call_marker(msg: &Value) -> String {
    msg["params"]["arguments"]["path"]
        .as_str()
        .or_else(|| msg["params"]["uri"].as_str())
        .unwrap_or("")
        .to_string()
}

/// The corpus: each call, and whether policy allows it.
fn corpus() -> Vec<(Value, bool)> {
    let call = |id: u64, tool: &str, marker: &str| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": {"path": marker}}
        })
    };
    vec![
        (call(1, "read_file", "/tmp/xcheck-allowed"), true),
        (call(2, "bash", "/tmp/xcheck-denied"), false),
        (call(3, "no_such_tool", "/tmp/xcheck-unknown"), false),
        (call(4, "read_file", "/tmp/xcheck-replayed-a"), true),
        (call(4, "read_file", "/tmp/xcheck-replayed-b"), true),
        (
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "file:///tmp/xcheck-resource"}
            }),
            true,
        ),
    ]
}

fn read_audit(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

#[test]
fn every_child_execution_is_backed_by_exactly_one_allow_stdio() {
    if !Path::new("/bin/sh").exists() {
        eprintln!("skipping: no /bin/sh");
        return;
    }
    let dir = scratch_dir();
    let config = dir.join("policy.toml");
    let script = dir.join("child.sh");
    let child_log = dir.join("child-received.jsonl");
    std::fs::write(&config, POLICY).expect("write policy");
    std::fs::write(&script, CHILD_SCRIPT).expect("write child script");

    let mut proxy = Command::new(BIN)
        .arg("--config")
        .arg(&config)
        .arg("--")
        .arg("/bin/sh")
        .arg(&script)
        .arg(&child_log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn vellaveto-proxy");

    let mut stdin = proxy.stdin.take().expect("proxy stdin");
    let stdout = proxy.stdout.take().expect("proxy stdout");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let corpus = corpus();
    for (msg, _) in &corpus {
        writeln!(stdin, "{msg}").expect("write to proxy");
        stdin.flush().expect("flush");
        // One response per request, sent before the next request so a reused
        // id is never in flight twice.
        let want_id = msg["id"].clone();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = rx
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no response to {msg}"));
            let resp: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            if resp["id"] == want_id {
                break;
            }
        }
    }
    drop(stdin);
    let _ = proxy.wait();

    let executed: Vec<String> = std::fs::read_to_string(&child_log)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|m| m["method"] == "tools/call" || m["method"] == "resources/read")
        .map(|m| call_marker(&m))
        .collect();
    let entries = read_audit(&dir.join("proxy-audit.log"));
    assert!(!entries.is_empty(), "the relay wrote no audit entries");

    for (msg, allowed) in &corpus {
        let marker = call_marker(msg);
        let runs = executed.iter().filter(|m| **m == marker).count();
        let allows = entries
            .iter()
            .filter(|e| e["verdict"] == json!("Allow"))
            .filter(|e| e["metadata"].get("event").is_none())
            .filter(|e| {
                e["action"]["parameters"]["path"] == json!(marker)
                    || e["action"]["parameters"]["uri"] == json!(marker)
            })
            .count();
        assert!(runs <= 1, "{marker} executed {runs} times: {executed:?}");
        assert_eq!(
            runs, allows,
            "{marker}: {runs} execution(s) but {allows} Allow decision(s)"
        );
        if *allowed {
            assert_eq!(allows, 1, "{marker} should have been allowed once");
        } else {
            assert_eq!(runs, 0, "{marker} was denied but executed");
        }
    }
    for m in &executed {
        assert!(
            corpus.iter().any(|(msg, _)| call_marker(msg) == *m),
            "unexpected execution {m}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
