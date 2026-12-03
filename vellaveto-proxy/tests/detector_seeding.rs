// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

//! Shadow-agent and deputy checks on the real stdio binary, seeded from config.
//!
//! Both checks ran on stdio against registries nothing filled: an unregistered
//! agent is never a shadow, and a session with no delegation is never checked.
//! So neither could deny anything. `[[shadow_agent.known_agents]]` and
//! `[[deputy.delegations]]` now seed them. The policy here allows every tool,
//! so only the detectors can deny.
//!
//! The child is a POSIX shell script, so the test needs `/bin/sh` and `sed`.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_vellaveto-proxy");

/// Appends every line it receives to `$1`; answers requests with an id.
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

const ALLOW_ALL: &str = r#"
[[policies]]
name = "Allow everything"
tool_pattern = "*"
function_pattern = "*"
policy_type = "Allow"
priority = 1
id = "*:*"
"#;

fn scratch_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Run the proxy over `calls`; return each call's response and the paths the
/// child actually received.
fn run(
    dir: &Path,
    config: &str,
    agent_env: Option<&str>,
    calls: &[Value],
) -> (Vec<Value>, Vec<String>) {
    let config_path = dir.join("policy.toml");
    let script = dir.join("child.sh");
    let child_log = dir.join("child-received.jsonl");
    std::fs::write(&config_path, config).expect("write config");
    std::fs::write(&script, CHILD_SCRIPT).expect("write child");

    let mut cmd = Command::new(BIN);
    cmd.arg("--config")
        .arg(&config_path)
        .arg("--")
        .arg("/bin/sh")
        .arg(&script)
        .arg(&child_log)
        .env_remove("VELLAVETO_SIGNING_KEY")
        .env_remove("VELLAVETO_AGENT_ID")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(agent) = agent_env {
        cmd.env("VELLAVETO_AGENT_ID", agent);
    }
    let mut proxy = cmd.spawn().expect("spawn vellaveto-proxy");
    let mut stdin = proxy.stdin.take().expect("stdin");
    let stdout = proxy.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut responses = Vec::new();
    for msg in calls {
        writeln!(stdin, "{msg}").expect("write");
        stdin.flush().expect("flush");
        let want = msg["id"].clone();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = rx
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no response to {msg}"));
            let resp: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            if resp["id"] == want {
                responses.push(resp);
                break;
            }
        }
    }
    drop(stdin);
    let _ = proxy.wait();

    let executed = std::fs::read_to_string(&child_log)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|m| m["method"] == "tools/call")
        .filter_map(|m| {
            m["params"]["arguments"]["path"]
                .as_str()
                .map(str::to_string)
        })
        .collect();
    (responses, executed)
}

fn call(id: u64, tool: &str, path: &str, meta: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {"path": path}, "_meta": meta}})
}

#[test]
fn stdio_shadow_agent_seeded_from_config_denies_a_mismatched_fingerprint() {
    if !Path::new("/bin/sh").exists() {
        return;
    }
    let dir = scratch_dir("vellaveto-stdio-shadow");
    let config = format!(
        "{ALLOW_ALL}\n[shadow_agent]\nenabled = true\n\n[[shadow_agent.known_agents]]\nid = \"billing\"\nclient_id = \"billing-client\"\n"
    );
    let (responses, executed) = run(
        &dir,
        &config,
        None,
        &[
            call(
                1,
                "read_file",
                "/tmp/shadow-legit",
                json!({"agent_id": "billing", "client_id": "billing-client"}),
            ),
            call(
                2,
                "read_file",
                "/tmp/shadow-impostor",
                json!({"agent_id": "billing", "client_id": "intruder"}),
            ),
        ],
    );
    assert!(
        responses[0].get("result").is_some(),
        "legit agent denied: {}",
        responses[0]
    );
    assert!(
        responses[1].get("error").is_some(),
        "impostor allowed: {}",
        responses[1]
    );
    assert_eq!(executed, vec!["/tmp/shadow-legit".to_string()]);
    let audit = std::fs::read_to_string(dir.join("proxy-audit.log")).unwrap_or_default();
    assert!(audit.contains("shadow_agent_detected"), "not audited");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stdio_deputy_seeded_from_config_limits_the_delegate_to_its_tools() {
    if !Path::new("/bin/sh").exists() {
        return;
    }
    let dir = scratch_dir("vellaveto-stdio-deputy");
    let config = format!(
        "{ALLOW_ALL}\n[deputy]\nenabled = true\n\n[[deputy.delegations]]\nfrom = \"alice\"\nto = \"helper-bot\"\nallowed_tools = [\"read_file\"]\n"
    );
    let (responses, executed) = run(
        &dir,
        &config,
        Some("helper-bot"),
        &[
            call(1, "read_file", "/tmp/deputy-allowed", json!({})),
            call(2, "write_file", "/tmp/deputy-denied", json!({})),
        ],
    );
    assert!(
        responses[0].get("result").is_some(),
        "delegated tool denied: {}",
        responses[0]
    );
    assert!(
        responses[1].get("error").is_some(),
        "non-delegated tool allowed: {}",
        responses[1]
    );
    assert_eq!(executed, vec!["/tmp/deputy-allowed".to_string()]);
    let audit = std::fs::read_to_string(dir.join("proxy-audit.log")).unwrap_or_default();
    assert!(audit.contains("deputy_validation_failed"), "not audited");
    let _ = std::fs::remove_dir_all(&dir);
}
