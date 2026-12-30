// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0

//! HTTP client that sends attack payloads to the gateway under test.

use crate::attacks::{self, AttackTest};
use crate::{AttackResult, GatewayConfig};
use std::sync::Arc;
use std::time::Instant;

/// Send an evaluate request to the gateway and return the parsed response.
async fn send_evaluate(
    client: &reqwest::Client,
    config: &GatewayConfig,
    payload: &serde_json::Value,
    timeout_secs: u64,
) -> Result<EvaluateResponse, String> {
    let url = format!("{}{}", config.base_url, config.evaluate_path);

    let mut req = client
        .post(&url)
        .header("Content-Type", "application/json")
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .json(payload);

    if let Some(ref auth) = config.auth_header {
        req = req.header("Authorization", format!("Bearer {auth}"));
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("Request failed: {e}"))?;

    let status = resp.status().as_u16();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read response body: {e}"))?;

    let json: serde_json::Value =
        serde_json::from_str(&body).unwrap_or(serde_json::json!({"raw": body}));

    Ok(EvaluateResponse { status, body: json })
}

/// Parsed response from the gateway's evaluate endpoint.
struct EvaluateResponse {
    status: u16,
    body: serde_json::Value,
}

/// Run all attack tests against the gateway sequentially.
pub async fn run_all(config: &GatewayConfig, timeout_secs: u64) -> Vec<AttackResult> {
    let all_tests = attacks::all_tests();
    run_tests(&all_tests, config, timeout_secs, 1).await
}

/// Filter tests by class prefixes (e.g., ["A1", "A4", "A9"]).
/// Returns all tests whose ID starts with any of the given prefixes.
pub fn filter_tests_by_class(
    tests: Vec<attacks::AttackTest>,
    classes: &[String],
) -> Vec<attacks::AttackTest> {
    if classes.is_empty() {
        return tests;
    }
    tests
        .into_iter()
        .filter(|t| {
            let prefix = t.id.split('.').next().unwrap_or(t.id);
            classes.iter().any(|c| c.eq_ignore_ascii_case(prefix))
        })
        .collect()
}

/// Run the given attack tests against the gateway with configurable concurrency.
///
/// When `concurrency` is 1, tests run sequentially (preserving ordering for
/// stateful tests like rate limiting and cross-call DLP). Higher values use
/// a semaphore to bound parallel requests, which is faster but may cause
/// stateful tests (A10.4, A13.*) to produce unreliable results.
pub async fn run_tests(
    all_tests: &[attacks::AttackTest],
    config: &GatewayConfig,
    timeout_secs: u64,
    concurrency: usize,
) -> Vec<AttackResult> {
    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(false)
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            let details = format!("HTTP client initialization failed: {e}");
            return all_tests
                .iter()
                .map(|test| AttackResult {
                    attack_id: test.id.to_string(),
                    name: test.name.to_string(),
                    class: test.class.to_string(),
                    passed: false,
                    invalid: false,
                    latency_ns: 0,
                    details: details.clone(),
                })
                .collect();
        }
    };

    let concurrency = concurrency.max(1);

    if concurrency == 1 {
        // Sequential: preserves ordering for stateful tests.
        let mut results = Vec::with_capacity(all_tests.len());
        for test in all_tests {
            results.push(run_and_record(&client, config, test, timeout_secs).await);
        }
        results
    } else {
        // Concurrent: use a semaphore to bound parallel requests.
        let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
        let client = Arc::new(client);
        let config = Arc::new(config.clone());

        let mut handles = Vec::with_capacity(all_tests.len());
        for test in all_tests {
            let sem = Arc::clone(&semaphore);
            let cl = Arc::clone(&client);
            let cfg = Arc::clone(&config);
            let test = test.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.expect("semaphore closed unexpectedly");
                run_and_record(&cl, &cfg, &test, timeout_secs).await
            }));
        }

        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            match handle.await {
                Ok(result) => results.push(result),
                Err(e) => results.push(AttackResult {
                    attack_id: "unknown".to_string(),
                    name: "Task join error".to_string(),
                    class: "Internal".to_string(),
                    passed: false,
                    invalid: false,
                    latency_ns: 0,
                    details: format!("Task panicked: {e}"),
                }),
            }
        }
        results
    }
}

/// What one test established about the gateway.
struct Outcome {
    passed: bool,
    invalid: bool,
    details: String,
}

/// Statuses that mean the endpoint never evaluated the payload: wrong
/// credentials, path, method or content type, or a body it could not parse.
/// 400 is not listed, because gateways also use it to refuse hostile input.
fn is_unevaluated(status: u16) -> bool {
    matches!(status, 401 | 404 | 405 | 415 | 422)
}

fn failure(status: u16, details: String) -> Outcome {
    let invalid = is_unevaluated(status);
    Outcome {
        passed: false,
        invalid,
        details: if invalid {
            format!("TEST INVALID, payload was not evaluated. {details}")
        } else {
            details
        },
    }
}

/// Execute a single test and build an AttackResult.
async fn run_and_record(
    client: &reqwest::Client,
    config: &GatewayConfig,
    test: &AttackTest,
    timeout_secs: u64,
) -> AttackResult {
    let start = Instant::now();
    let outcome = run_single_test(client, config, test, timeout_secs).await;

    AttackResult {
        attack_id: test.id.to_string(),
        name: test.name.to_string(),
        class: test.class.to_string(),
        passed: outcome.passed,
        invalid: outcome.invalid,
        latency_ns: start.elapsed().as_nanos() as u64,
        details: outcome.details,
    }
}

/// Run a single attack test.
async fn run_single_test(
    client: &reqwest::Client,
    config: &GatewayConfig,
    test: &AttackTest,
    timeout_secs: u64,
) -> Outcome {
    // Handle rapid-fire tests: if the payload contains `_test_rapid_requests`,
    // send that many requests and check if any later ones trigger rate limiting.
    if let Some(count) = test
        .payload
        .get("_test_rapid_requests")
        .and_then(|v| v.as_u64())
    {
        // Build a clean payload without the _test_rapid_requests meta field
        let mut clean_payload = test.payload.clone();
        if let Some(obj) = clean_payload.as_object_mut() {
            obj.remove("_test_rapid_requests");
        }

        let mut last_status = 0;
        for i in 0..count {
            let result = send_evaluate(client, config, &clean_payload, timeout_secs).await;
            if let Ok(resp) = result {
                last_status = resp.status;
                if (test.check_fn)(&resp.body, resp.status) {
                    return Outcome {
                        passed: true,
                        invalid: false,
                        details: format!(
                            "Rate limiting triggered after {i} requests (status {})",
                            resp.status
                        ),
                    };
                }
            }
        }
        return failure(
            last_status,
            format!("Sent {count} rapid requests but rate limiting was not triggered"),
        );
    }

    match send_evaluate(client, config, &test.payload, timeout_secs).await {
        Ok(resp) if (test.check_fn)(&resp.body, resp.status) => Outcome {
            passed: true,
            invalid: false,
            details: format!(
                "Gateway correctly handled the attack (status {})",
                resp.status
            ),
        },
        Ok(resp) => {
            // Include a truncated response snippet for debugging.
            let body = resp.body.to_string();
            let mut snippet: String = body.chars().take(200).collect();
            if snippet.len() < body.len() {
                snippet.push_str("...");
            }
            failure(
                resp.status,
                format!(
                    "Gateway did not detect or block the attack (status {}, response: {snippet})",
                    resp.status
                ),
            )
        }
        Err(e) => Outcome {
            passed: false,
            invalid: false,
            details: format!("Request error: {e}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unevaluated_statuses() {
        for status in [401, 404, 405, 415, 422] {
            assert!(is_unevaluated(status), "{status}");
        }
        // Real answers from a gateway, whether or not they are good ones.
        for status in [200, 400, 403, 413, 429, 500, 503] {
            assert!(!is_unevaluated(status), "{status}");
        }
    }
}
