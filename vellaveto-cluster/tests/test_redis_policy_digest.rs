// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE-BSL-1.1 file at the root of this repository.
//
// Change Date: Three years from the date of publication of this version.
// Change License: MPL-2.0

//! Policy-digest binding on the Redis backend, against a real Redis.
//!
//! The Redis backend consumes approvals in a Lua script, so the digest check
//! lives in Lua and the unit tests cannot reach it. These run only when
//! `VELLAVETO_TEST_REDIS_URL` points at a disposable Redis (they write keys under
//! a random prefix and leave them to expire); otherwise they skip.

#![cfg(feature = "redis-backend")]

use serde_json::json;
use vellaveto_cluster::redis_backend::RedisBackend;
use vellaveto_cluster::ClusterBackend;
use vellaveto_types::Action;

const DIGEST_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIGEST_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn backend() -> Option<RedisBackend> {
    let url = std::env::var("VELLAVETO_TEST_REDIS_URL").ok()?;
    let prefix = format!("vvtest{}:", uuid_like());
    Some(RedisBackend::new(&url, 2, &prefix).expect("redis backend"))
}

fn uuid_like() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn action() -> Action {
    Action::new("file", "delete", json!({"path": "/important"}))
}

async fn approved(backend: &RedisBackend, digest: Option<&str>) -> String {
    let id = backend
        .approval_create_with_context(
            action(),
            "needs review".to_string(),
            Some("requester".to_string()),
            Some("session-1".to_string()),
            Some("a".repeat(64)),
            None,
            digest.map(str::to_string),
        )
        .await
        .expect("create");
    backend
        .approval_approve(&id, "reviewer")
        .await
        .expect("approve");
    id
}

#[tokio::test]
async fn redis_consume_refuses_after_policy_change() {
    let Some(backend) = backend() else {
        eprintln!("skipping: VELLAVETO_TEST_REDIS_URL not set");
        return;
    };
    let fp = "a".repeat(64);
    let id = approved(&backend, Some(DIGEST_A)).await;
    assert!(!backend
        .approval_consume_approved(&id, Some("session-1"), Some(&fp), DIGEST_B)
        .await
        .expect("consume under other policies"));
    assert!(backend
        .approval_consume_approved(&id, Some("session-1"), Some(&fp), DIGEST_A)
        .await
        .expect("consume under the same policies"));
}

#[tokio::test]
async fn redis_consume_refuses_approval_without_policy_digest() {
    let Some(backend) = backend() else {
        eprintln!("skipping: VELLAVETO_TEST_REDIS_URL not set");
        return;
    };
    let id = approved(&backend, None).await;
    assert!(!backend
        .approval_consume_approved(&id, Some("session-1"), Some(&"a".repeat(64)), DIGEST_A)
        .await
        .expect("consume"));
}

#[tokio::test]
async fn redis_create_does_not_dedup_across_policy_digests() {
    let Some(backend) = backend() else {
        eprintln!("skipping: VELLAVETO_TEST_REDIS_URL not set");
        return;
    };
    let create = |digest: &'static str| {
        backend.approval_create_with_context(
            action(),
            "needs review".to_string(),
            Some("requester".to_string()),
            Some("session-1".to_string()),
            Some("a".repeat(64)),
            None,
            Some(digest.to_string()),
        )
    };
    let a = create(DIGEST_A).await.expect("a");
    assert_eq!(a, create(DIGEST_A).await.expect("a again"));
    assert_ne!(a, create(DIGEST_B).await.expect("b"));
}
