// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE-BSL-1.1 file at the root of this repository.
//
// Change Date: Three years from the date of publication of this version.
// Change License: MPL-2.0

//! Server startup: refuse an unreadable audit log, and honour `--data-dir`.
//!
//! The server must refuse to start when its audit log cannot be read.
//!
//! `initialize_chain()` fails on an unreadable or oversized log (a tampered one
//! starts a new chain segment instead). The server used to log a warning and
//! serve anyway, with the chain head unseeded and the sequence counter at 0, so
//! new entries reused sequence numbers. The stdio proxy and the shield already
//! refused to start. Here the audit log path is a directory.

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
fn server_refuses_to_start_with_an_unreadable_audit_log() {
    let dir = scratch_dir("vellaveto-server-failclosed");
    let config = dir.join("config.toml");
    std::fs::write(&config, POLICY).expect("write config");
    // The server writes audit.log beside its config; make that a directory.
    std::fs::create_dir_all(dir.join("audit.log")).expect("blocker");

    let child = Command::new(env!("CARGO_BIN_EXE_vellaveto"))
        .args(["serve", "--config"])
        .arg(&config)
        .args(["--port", &free_port().to_string(), "--allow-anonymous"])
        .env_remove("VELLAVETO_API_KEY")
        .env_remove("VELLAVETO_SIGNING_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vellaveto");
    let (status, stderr) =
        exit_within(child, Duration::from_secs(30)).unwrap_or_else(|e| panic!("{e}"));
    assert!(!status.success(), "exited successfully: {stderr}");
    assert!(
        stderr.contains("audit chain"),
        "unexpected failure: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Minimal HTTP/1.1 request over std, so the test needs no HTTP client crate.
fn http(port: u16, method: &str, path: &str, body: &str) -> Option<String> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut out = String::new();
    stream.read_to_string(&mut out).ok()?;
    Some(out)
}

/// `--data-dir` moves the server's state off the config directory, which the
/// Helm chart mounts read-only from a ConfigMap. Before this flag the server
/// always wrote `audit.log`, its signing key and `approvals.jsonl` next to the
/// config, so in the chart they were not on the persistent volume the chart
/// keeps and ships.
#[test]
fn server_writes_its_state_to_data_dir() {
    let config_dir = scratch_dir("vellaveto-server-cfg");
    let data_dir = scratch_dir("vellaveto-server-data").join("state");
    let config = config_dir.join("config.toml");
    std::fs::write(&config, POLICY).expect("write config");
    let port = free_port();

    let mut child = Command::new(env!("CARGO_BIN_EXE_vellaveto"))
        .args(["serve", "--config"])
        .arg(&config)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["--port", &port.to_string(), "--allow-anonymous"])
        .env_remove("VELLAVETO_API_KEY")
        .env_remove("VELLAVETO_SIGNING_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn vellaveto");

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut up = false;
    while Instant::now() < deadline {
        if http(port, "GET", "/health", "").is_some_and(|r| r.starts_with("HTTP/1.1 200")) {
            up = true;
            break;
        }
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let evaluated = up
        && http(
            port,
            "POST",
            "/api/evaluate",
            r#"{"tool":"read_file","function":"read","parameters":{"path":"/tmp/x"}}"#,
        )
        .is_some_and(|r| r.starts_with("HTTP/1.1 200"));
    let _ = child.kill();
    let _ = child.wait();

    assert!(up, "server did not come up with --data-dir");
    assert!(evaluated, "evaluate request failed");
    let audit = std::fs::read_to_string(data_dir.join("audit.log")).unwrap_or_default();
    assert!(!audit.is_empty(), "no audit entries in --data-dir");
    assert!(
        data_dir.join("audit.signing-key").exists(),
        "signing key not in --data-dir"
    );
    for leaked in ["audit.log", "audit.signing-key", "approvals.jsonl"] {
        assert!(
            !config_dir.join(leaked).exists(),
            "{leaked} was written beside the config despite --data-dir"
        );
    }
    let _ = std::fs::remove_dir_all(&config_dir);
    let _ = std::fs::remove_dir_all(data_dir.parent().unwrap_or(&data_dir));
}
