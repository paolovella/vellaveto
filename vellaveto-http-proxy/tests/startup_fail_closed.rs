// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE-BSL-1.1 file at the root of this repository.
//
// Change Date: Three years from the date of publication of this version.
// Change License: MPL-2.0

//! The HTTP proxy must refuse to start when its audit log cannot be read.
//!
//! `initialize_chain()` fails on an unreadable or oversized log (a tampered one
//! starts a new chain segment instead). The proxy used to log a warning and
//! serve anyway, with the chain head unseeded and the sequence counter at 0, so
//! new entries reused sequence numbers. The stdio proxy and the shield already
//! refused to start. Here `--audit-log` points at a directory.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const POLICY: &str = r#"
[[policies]]
name = "Allow file reads"
tool_pattern = "read_file"
function_pattern = "*"
policy_type = "Allow"
priority = 10
id = "read_file:*"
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

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("free port")
}

/// Wait for `child` to exit; if it is still running after `limit`, kill it and
/// report that it kept serving.
fn exit_within(
    mut child: Child,
    limit: Duration,
) -> Result<(std::process::ExitStatus, String), String> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut stderr = String::new();
            if let Some(mut e) = child.stderr.take() {
                use std::io::Read;
                let _ = e.read_to_string(&mut stderr);
            }
            return Ok((status, stderr));
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "still running after {limit:?}: it started with an unreadable audit log"
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn http_proxy_refuses_to_start_with_an_unreadable_audit_log() {
    let dir = scratch_dir("vellaveto-http-failclosed");
    let config = dir.join("config.toml");
    std::fs::write(&config, POLICY).expect("write config");
    let audit = dir.join("audit.log");
    std::fs::create_dir_all(&audit).expect("blocker");

    let child = Command::new(env!("CARGO_BIN_EXE_vellaveto-http-proxy"))
        .arg("--config")
        .arg(&config)
        .arg("--audit-log")
        .arg(&audit)
        .args(["--upstream", "http://127.0.0.1:9/mcp"])
        .args(["--listen", &format!("127.0.0.1:{}", free_port())])
        .env_remove("VELLAVETO_SIGNING_KEY")
        // A throwaway value: the proxy requires a key before it reaches the audit log.
        .env(
            "VELLAVETO_API_KEY",
            "startup-fail-closed-test-key-0123456789",
        )
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vellaveto-http-proxy");
    let (status, stderr) =
        exit_within(child, Duration::from_secs(30)).unwrap_or_else(|e| panic!("{e}"));
    assert!(!status.success(), "exited successfully: {stderr}");
    assert!(
        stderr.contains("audit chain"),
        "unexpected failure: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
