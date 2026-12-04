// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

//! Resolve the Ed25519 key that signs audit checkpoints, persistently by default.
//!
//! Checkpoints are what detect a truncated audit log: each records the entry
//! count and chain head it covered, so a log that later holds fewer entries
//! fails verification. Two things undermined that:
//!
//! - Only `vellaveto-server` had a key. The HTTP proxy, the stdio proxy and the
//!   shield built their `AuditLogger` without one, so `create_checkpoint()`
//!   failed and no checkpoint was ever written on the enforcement path.
//! - The server's fallback was a fresh key per process. Verification pins the
//!   first checkpoint's key (key continuity), so after any restart the chain
//!   stopped verifying unless `VELLAVETO_SIGNING_KEY` was set.
//!
//! [`resolve_signing_key`] is the one place every binary gets its key from:
//!
//! 1. `VELLAVETO_SIGNING_KEY` (64 hex chars), if set. Invalid is an error.
//! 2. Otherwise the key file next to the audit log (`<stem>.signing-key`),
//!    created on first use with `O_EXCL` and mode `0600`. An existing file that
//!    is a symlink, is not a regular file, is readable or writable by group or
//!    others, or does not parse is an **error**, never silently replaced: a
//!    replaced key would break continuity and hide exactly the tampering the
//!    checkpoints exist to show.
//! 3. An ephemeral key only when the file cannot be created at all (for
//!    example a read-only directory), reported so the caller can warn.
//!
//! The key file sits beside the log, so whoever can rewrite the log directory
//! can also replace the key. Key continuity makes a replacement visible as a
//! verification failure; pinning the public key with `VELLAVETO_TRUSTED_KEY`
//! is what stops a forged chain signed under a new key from verifying.

use crate::types::AuditError;
use ed25519_dalek::SigningKey;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Environment variable holding a hex-encoded 32-byte Ed25519 seed.
pub const SIGNING_KEY_ENV: &str = "VELLAVETO_SIGNING_KEY";

/// Upper bound on the key file size read from disk.
const MAX_KEY_FILE_BYTES: u64 = 256;

/// Where the key came from, for the caller's startup log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningKeySource {
    /// `VELLAVETO_SIGNING_KEY`.
    Environment,
    /// The key file beside the audit log; `created` is true on first use.
    KeyFile { path: PathBuf, created: bool },
    /// A per-process key: checkpoints will not verify across a restart.
    Ephemeral { reason: String },
}

/// A resolved checkpoint signing key and where it came from.
pub struct ResolvedSigningKey {
    pub key: SigningKey,
    pub source: SigningKeySource,
}

impl std::fmt::Debug for ResolvedSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSigningKey")
            .field("key", &"[REDACTED]")
            .field("verifying_key", &self.verifying_key_hex())
            .field("source", &self.source)
            .finish()
    }
}

impl ResolvedSigningKey {
    /// Hex-encoded public key, safe to log and to pin as `VELLAVETO_TRUSTED_KEY`.
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().as_bytes())
    }

    /// Log where the key came from: info for a persistent key, a `SECURITY:`
    /// warning for an ephemeral one.
    pub fn log_source(&self) {
        let vk = self.verifying_key_hex();
        match &self.source {
            SigningKeySource::Environment => tracing::info!(
                "Audit checkpoint key loaded from {SIGNING_KEY_ENV} (verifying key {vk})"
            ),
            SigningKeySource::KeyFile { path, created } => tracing::info!(
                "Audit checkpoint key {} {} (verifying key {vk})",
                if *created {
                    "created at"
                } else {
                    "loaded from"
                },
                path.display()
            ),
            SigningKeySource::Ephemeral { reason } => tracing::warn!(
                "SECURITY: using an ephemeral audit checkpoint key ({reason}); checkpoints \
                 will not verify after a restart. Set {SIGNING_KEY_ENV} or make the audit \
                 directory writable. (verifying key {vk})"
            ),
        }
    }
}

/// The key file used for an audit log: `<dir>/<stem>.signing-key`.
pub fn signing_key_path_for(audit_path: &Path) -> PathBuf {
    let stem = audit_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("audit");
    let parent = audit_path.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!("{stem}.signing-key"))
}

/// Resolve the checkpoint signing key for `audit_path`, reading
/// `VELLAVETO_SIGNING_KEY` from the environment.
pub fn resolve_signing_key(audit_path: &Path) -> Result<ResolvedSigningKey, AuditError> {
    let env = std::env::var(SIGNING_KEY_ENV).ok().map(Zeroizing::new);
    resolve_signing_key_with(env.as_deref().map(String::as_str), audit_path)
}

/// [`resolve_signing_key`] with the environment value passed in, for tests.
pub fn resolve_signing_key_with(
    env_value: Option<&str>,
    audit_path: &Path,
) -> Result<ResolvedSigningKey, AuditError> {
    if let Some(hex_key) = env_value.filter(|v| !v.is_empty()) {
        let key = parse_hex_seed(hex_key)
            .map_err(|e| AuditError::Validation(format!("Invalid {SIGNING_KEY_ENV}: {e}")))?;
        return Ok(ResolvedSigningKey {
            key,
            source: SigningKeySource::Environment,
        });
    }

    let path = signing_key_path_for(audit_path);
    if let Some(key) = load_key_file(&path)? {
        return Ok(ResolvedSigningKey {
            key,
            source: SigningKeySource::KeyFile {
                path,
                created: false,
            },
        });
    }

    let key = SigningKey::generate(&mut rand::rng());
    match create_key_file(&path, &key) {
        Ok(()) => Ok(ResolvedSigningKey {
            key,
            source: SigningKeySource::KeyFile {
                path,
                created: true,
            },
        }),
        // Another process created it between our check and our create: use theirs,
        // so both sign with the same key.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match load_key_file(&path)? {
            Some(key) => Ok(ResolvedSigningKey {
                key,
                source: SigningKeySource::KeyFile {
                    path,
                    created: false,
                },
            }),
            None => Err(AuditError::Validation(format!(
                "signing key file {} vanished while being created",
                path.display()
            ))),
        },
        Err(e) => Ok(ResolvedSigningKey {
            key,
            source: SigningKeySource::Ephemeral {
                reason: format!("cannot create {}: {e}", path.display()),
            },
        }),
    }
}

fn parse_hex_seed(hex_key: &str) -> Result<SigningKey, String> {
    let bytes = Zeroizing::new(hex::decode(hex_key.trim()).map_err(|e| format!("not hex: {e}"))?);
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("must be 32 bytes (64 hex chars), got {}", bytes.len()))?,
    );
    Ok(SigningKey::from_bytes(&seed))
}

/// Load an existing key file. `Ok(None)` only when there is no file at all.
fn load_key_file(path: &Path) -> Result<Option<SigningKey>, AuditError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        // No file: either it is absent, or a path component is not a directory
        // (in which case creating it fails next and the caller goes ephemeral).
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(AuditError::Io(e)),
    };
    let shown = path.display();
    if meta.file_type().is_symlink() {
        return Err(AuditError::Validation(format!(
            "refusing signing key file {shown}: it is a symlink"
        )));
    }
    if !meta.is_file() {
        return Err(AuditError::Validation(format!(
            "refusing signing key file {shown}: not a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(AuditError::Validation(format!(
                "refusing signing key file {shown}: mode {mode:o} gives group or others \
                 access; run chmod 600 on it"
            )));
        }
    }
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(AuditError::Validation(format!(
            "refusing signing key file {shown}: {} bytes is too large for a key",
            meta.len()
        )));
    }
    let mut contents = Zeroizing::new(String::new());
    std::fs::File::open(path)?
        .take(MAX_KEY_FILE_BYTES)
        .read_to_string(&mut contents)?;
    parse_hex_seed(&contents)
        .map(Some)
        .map_err(|e| AuditError::Validation(format!("signing key file {shown}: {e}")))
}

/// Create the key file exclusively, owner read/write only.
fn create_key_file(path: &Path, key: &SigningKey) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            // Re-kinded so that only the exclusive create below can report
            // AlreadyExists: create_dir_all says AlreadyExists when the parent
            // is a regular file, which is not the creation race.
            std::fs::create_dir_all(parent).map_err(std::io::Error::other)?;
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let encoded = Zeroizing::new(hex::encode(key.to_bytes()));
    file.write_all(encoded.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

/// Environment variable pinning the checkpoint verifying key (64 hex chars).
pub const TRUSTED_KEY_ENV: &str = "VELLAVETO_TRUSTED_KEY";

/// `VELLAVETO_TRUSTED_KEY`, validated: `Ok(None)` when unset or empty.
pub fn trusted_key_from_env() -> Result<Option<String>, AuditError> {
    trusted_key_from(std::env::var(TRUSTED_KEY_ENV).ok().as_deref())
}

fn trusted_key_from(value: Option<&str>) -> Result<Option<String>, AuditError> {
    let Some(key) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let bytes = hex::decode(key)
        .map_err(|e| AuditError::Validation(format!("Invalid {TRUSTED_KEY_ENV} hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(AuditError::Validation(format!(
            "{TRUSTED_KEY_ENV} must be exactly 32 bytes (64 hex chars), got {}",
            bytes.len()
        )));
    }
    Ok(Some(key.to_string()))
}

/// Give `logger` its checkpoint signing key and, if pinned, its trusted
/// verifying key. Every binary that writes an audit log calls this, so none of
/// them is left unable to checkpoint.
pub fn configure_checkpoint_signing(
    logger: crate::AuditLogger,
    audit_path: &Path,
) -> Result<crate::AuditLogger, AuditError> {
    let resolved = resolve_signing_key(audit_path)?;
    resolved.log_source();
    let mut logger = logger.with_signing_key(resolved.key);
    if let Some(trusted) = trusted_key_from_env()? {
        tracing::info!("Checkpoint trust anchor pinned to key: {trusted}");
        logger = logger.with_trusted_key(trusted);
    }
    Ok(logger)
}

/// Create a signed checkpoint every `every`, skipping the immediate first tick.
///
/// A failure is logged and the task keeps going: a missed checkpoint narrows
/// what truncation can be detected, it does not stop the proxy.
pub fn spawn_periodic_checkpoints(
    audit: std::sync::Arc<crate::AuditLogger>,
    every: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(every);
        interval.tick().await;
        loop {
            interval.tick().await;
            match audit.create_checkpoint().await {
                Ok(cp) => tracing::info!(
                    "Audit checkpoint created: {} ({} entries)",
                    cp.id,
                    cp.entry_count
                ),
                Err(e) => tracing::warn!("Failed to create audit checkpoint: {}", e),
            }
        }
    })
}

/// `VELLAVETO_CHECKPOINT_INTERVAL` in seconds, default 300; 0 disables.
pub fn checkpoint_interval_from_env() -> u64 {
    std::env::var("VELLAVETO_CHECKPOINT_INTERVAL")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(300)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuditLogger;
    use serde_json::json;
    use vellaveto_types::{Action, Verdict};

    fn audit_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("audit.log")
    }

    #[test]
    fn test_resolve_signing_key_creates_owner_only_file_then_reuses_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = resolve_signing_key_with(None, &audit_path(&dir)).expect("first");
        let path = signing_key_path_for(&audit_path(&dir));
        assert_eq!(
            first.source,
            SigningKeySource::KeyFile {
                path: path.clone(),
                created: true
            }
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "key file mode {mode:o}");
        }
        let second = resolve_signing_key_with(None, &audit_path(&dir)).expect("second");
        assert_eq!(
            second.source,
            SigningKeySource::KeyFile {
                path,
                created: false
            }
        );
        assert_eq!(first.verifying_key_hex(), second.verifying_key_hex());
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_signing_key_refuses_group_readable_key_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        resolve_signing_key_with(None, &audit_path(&dir)).expect("create");
        let path = signing_key_path_for(&audit_path(&dir));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        let err = resolve_signing_key_with(None, &audit_path(&dir)).expect_err("must refuse");
        assert!(err.to_string().contains("chmod 600"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_signing_key_refuses_symlinked_key_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let elsewhere = dir.path().join("attacker.key");
        std::fs::write(&elsewhere, hex::encode([7u8; 32])).expect("write");
        std::os::unix::fs::symlink(&elsewhere, signing_key_path_for(&audit_path(&dir)))
            .expect("symlink");
        let err = resolve_signing_key_with(None, &audit_path(&dir)).expect_err("must refuse");
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn test_resolve_signing_key_refuses_corrupt_key_file_instead_of_replacing_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        resolve_signing_key_with(None, &audit_path(&dir)).expect("create");
        let path = signing_key_path_for(&audit_path(&dir));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("open");
        f.write_all(b"not a key").expect("write");
        drop(f);
        assert!(resolve_signing_key_with(None, &audit_path(&dir)).is_err());
        assert_eq!(std::fs::read(&path).expect("read"), b"not a key");
    }

    #[test]
    fn test_resolve_signing_key_env_wins_and_invalid_env_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed = hex::encode([9u8; 32]);
        let r = resolve_signing_key_with(Some(&seed), &audit_path(&dir)).expect("env");
        assert_eq!(r.source, SigningKeySource::Environment);
        assert!(!signing_key_path_for(&audit_path(&dir)).exists());
        assert!(resolve_signing_key_with(Some("abcd"), &audit_path(&dir)).is_err());
        assert!(resolve_signing_key_with(Some("zz"), &audit_path(&dir)).is_err());
    }

    #[test]
    fn test_resolve_signing_key_falls_back_to_ephemeral_when_uncreatable() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A regular file where the directory should be: creation fails even as root.
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"x").expect("write");
        let r = resolve_signing_key_with(None, &blocker.join("audit.log")).expect("ephemeral");
        assert!(
            matches!(r.source, SigningKeySource::Ephemeral { .. }),
            "{:?}",
            r.source
        );
    }

    #[test]
    fn test_trusted_key_from_validates_length_and_hex() {
        assert_eq!(trusted_key_from(None).expect("unset"), None);
        assert_eq!(trusted_key_from(Some("")).expect("empty"), None);
        let good = hex::encode([1u8; 32]);
        assert_eq!(trusted_key_from(Some(&good)).expect("good"), Some(good));
        assert!(trusted_key_from(Some("abcd")).is_err());
        assert!(trusted_key_from(Some("zz")).is_err());
    }

    #[test]
    fn test_resolved_signing_key_debug_redacts_the_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let r = resolve_signing_key_with(None, &audit_path(&dir)).expect("key");
        let secret = hex::encode(r.key.to_bytes());
        let shown = format!("{r:?}");
        assert!(!shown.contains(&secret));
        assert!(shown.contains("REDACTED"));
    }

    async fn log_one(logger: &AuditLogger, n: u32) {
        let action = Action::new("read_file", "read", json!({ "n": n }));
        logger
            .log_entry(&action, &Verdict::Allow, json!({}))
            .await
            .expect("log");
    }

    /// The point of a persistent key: checkpoints written before a restart still
    /// verify after it, and a truncated log is then caught.
    #[tokio::test]
    async fn test_persistent_key_survives_restart_and_catches_truncation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = audit_path(&dir);

        let first = resolve_signing_key_with(None, &path).expect("key");
        let logger = AuditLogger::new(path.clone()).with_signing_key(first.key);
        for n in 0..3 {
            log_one(&logger, n).await;
        }
        logger.create_checkpoint().await.expect("checkpoint 1");
        drop(logger);

        // "Restart": a new logger with the key resolved again from disk.
        let second = resolve_signing_key_with(None, &path).expect("key again");
        let logger = AuditLogger::new(path.clone()).with_signing_key(second.key);
        logger.initialize_chain().await.expect("chain");
        log_one(&logger, 3).await;
        logger.create_checkpoint().await.expect("checkpoint 2");
        let v = logger.verify_checkpoints().await.expect("verify");
        assert!(
            v.valid,
            "checkpoints across a restart: {:?}",
            v.failure_reason
        );

        // Drop the last entry: the second checkpoint now covers more than the log holds.
        let text = std::fs::read_to_string(&path).expect("read log");
        let kept: Vec<&str> = text.lines().collect();
        let truncated = kept[..kept.len() - 1].join("\n") + "\n";
        std::fs::write(&path, truncated).expect("truncate");
        let v = AuditLogger::new(path.clone())
            .verify_checkpoints()
            .await
            .expect("verify");
        assert!(!v.valid, "truncation went undetected");
        assert!(
            v.failure_reason
                .as_deref()
                .unwrap_or("")
                .contains("truncated"),
            "{:?}",
            v.failure_reason
        );
    }

    /// Control: with a fresh key per process, as before, the chain stops
    /// verifying after a restart.
    #[tokio::test]
    async fn test_ephemeral_keys_break_verification_across_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = audit_path(&dir);
        let logger =
            AuditLogger::new(path.clone()).with_signing_key(AuditLogger::generate_signing_key());
        log_one(&logger, 0).await;
        logger.create_checkpoint().await.expect("checkpoint 1");
        drop(logger);
        let logger =
            AuditLogger::new(path.clone()).with_signing_key(AuditLogger::generate_signing_key());
        logger.initialize_chain().await.expect("chain");
        log_one(&logger, 1).await;
        logger.create_checkpoint().await.expect("checkpoint 2");
        let v = logger.verify_checkpoints().await.expect("verify");
        assert!(!v.valid);
    }
}
