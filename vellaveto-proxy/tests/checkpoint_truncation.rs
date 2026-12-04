// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

//! Truncating the stdio proxy's audit log must be detectable.
//!
//! Tail truncation is caught by signed checkpoints: each records how many
//! entries it covered. This binary used to build its `AuditLogger` without a
//! signing key, so `create_checkpoint()` always failed, no checkpoint was ever
//! written, and dropping the last entries of the log verified clean. It now
//! resolves a persistent key and writes a checkpoint on exit; this runs the real
//! binary and then truncates what it wrote.
//!
//! The child is a POSIX shell script, so the test needs `/bin/sh` and `sed`.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use vellaveto_audit::AuditLogger;

const BIN: &str = env!("CARGO_BIN_EXE_vellaveto-proxy");

const CHILD_SCRIPT: &str = r#"#!/bin/sh
while IFS= read -r line; do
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
"#;

fn scratch_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "vellaveto-stdio-ckpt-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

/// Run the proxy over `calls` read_file calls and let it exit.
fn run_proxy(dir: &Path, calls: u64) {
    let config = dir.join("policy.toml");
    let script = dir.join("child.sh");
    std::fs::write(&config, POLICY).expect("write policy");
    std::fs::write(&script, CHILD_SCRIPT).expect("write child script");

    let mut proxy = Command::new(BIN)
        .arg("--config")
        .arg(&config)
        .arg("--")
        .arg("/bin/sh")
        .arg(&script)
        .env_remove("VELLAVETO_SIGNING_KEY")
        .env_remove("VELLAVETO_TRUSTED_KEY")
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

    for id in 1..=calls {
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": format!("/tmp/ckpt-{id}")}}
        });
        writeln!(stdin, "{msg}").expect("write to proxy");
        stdin.flush().expect("flush");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = rx
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no response to call {id}"));
            let resp: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            if resp["id"] == json!(id) {
                break;
            }
        }
    }
    drop(stdin);
    let _ = proxy.wait();
}

#[tokio::test]
async fn truncating_the_stdio_proxy_audit_log_is_detected() {
    if !Path::new("/bin/sh").exists() {
        eprintln!("skipping: no /bin/sh");
        return;
    }
    let dir = scratch_dir();
    let audit_path = dir.join("proxy-audit.log");

    run_proxy(&dir, 3);
    // A second run reuses the key file, so its checkpoint chains on the first.
    run_proxy(&dir, 2);

    let key_file = dir.join("proxy-audit.signing-key");
    assert!(key_file.exists(), "no persistent signing key was created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file)
            .expect("key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "key file mode {mode:o}");
    }

    let intact = AuditLogger::new(audit_path.clone())
        .verify_checkpoints()
        .await
        .expect("verify");
    assert!(
        intact.valid && intact.checkpoints_checked >= 2,
        "expected two valid checkpoints across both runs: {intact:?}"
    );

    // Drop the last entry the proxy wrote.
    let text = std::fs::read_to_string(&audit_path).expect("read audit log");
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() > 1, "audit log too short: {}", lines.len());
    std::fs::write(&audit_path, lines[..lines.len() - 1].join("\n") + "\n").expect("truncate");

    let after = AuditLogger::new(audit_path.clone())
        .verify_checkpoints()
        .await
        .expect("verify");
    assert!(
        !after.valid,
        "truncated audit log still verified: {after:?}"
    );
    assert!(
        after
            .failure_reason
            .as_deref()
            .unwrap_or("")
            .contains("truncated"),
        "{after:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
