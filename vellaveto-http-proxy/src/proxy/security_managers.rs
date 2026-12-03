// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE-BSL-1.1 file at the root of this repository.
//
// Change Date: Three years from the date of publication of this version.
// Change License: MPL-2.0

//! The config-gated detectors the HTTP proxy runs, built from `PolicyConfig`.
//!
//! `ProxyState` has fields for six detectors, and the `vellaveto-http-proxy`
//! binary used to set all six to `None` unconditionally, under a comment saying
//! they were "initialized via vellaveto-server when running in server mode".
//! The server does not embed this proxy, so none of them ever ran here,
//! whatever the config said.
//!
//! Checking the handlers showed the six are not alike. Five are consumed on
//! the HTTP, WebSocket and gRPC paths, so those five are built here:
//!
//! - the **circuit breaker**, checked at `tools/call` and `resources/read`;
//! - **schema lineage** (`[schema_poisoning]`, with `governance.block_tool_drift`),
//!   observed on every `tools/list` response through the shared hook in
//!   `helpers::extract_annotations_from_response`;
//! - the **sampling detector**, checked on `sampling/createMessage` after the
//!   sampling policy allows it, as the stdio relay does;
//! - the **shadow-agent detector** and **deputy validator**, checked at
//!   `tools/call` by `helpers::check_agent_identity`. Both are seeded from
//!   config (`[[shadow_agent.known_agents]]`, `[[deputy.delegations]]`), the
//!   same way as on stdio; without entries they have nothing to compare against.
//!
//! The sixth, step-up auth, has a `ProxyState` field that nothing in this
//! crate reads; its tracker is used only by the server's routes. It stays
//! `None`, and enabling it in config logs a warning that it is not enforced on
//! these transports.

use std::sync::Arc;

use vellaveto_config::PolicyConfig;
use vellaveto_engine::circuit_breaker::CircuitBreakerManager;
use vellaveto_engine::deputy::DeputyValidator;
use vellaveto_mcp::sampling_detector::SamplingDetector;
use vellaveto_mcp::schema_poisoning::SchemaLineageTracker;
use vellaveto_mcp::shadow_agent::ShadowAgentDetector;

/// Detectors this proxy enforces, each `Some` only when its section is enabled.
#[derive(Default)]
pub struct SecurityManagers {
    pub circuit_breaker: Option<Arc<CircuitBreakerManager>>,
    pub schema_lineage: Option<Arc<SchemaLineageTracker>>,
    pub sampling_detector: Option<Arc<SamplingDetector>>,
    pub shadow_agent: Option<Arc<ShadowAgentDetector>>,
    pub deputy: Option<Arc<DeputyValidator>>,
}

impl SecurityManagers {
    /// Build each enforced detector its config section enables, exactly as
    /// `vellaveto-server` does, and warn about enabled ones this proxy does
    /// not enforce.
    pub fn from_config(config: &PolicyConfig) -> Self {
        let managers = Self {
            circuit_breaker: config.circuit_breaker.enabled.then(|| {
                Arc::new(CircuitBreakerManager::with_config(
                    config.circuit_breaker.failure_threshold,
                    config.circuit_breaker.success_threshold,
                    config.circuit_breaker.open_duration_secs,
                    config.circuit_breaker.half_open_max_requests,
                ))
            }),
            schema_lineage: config.schema_poisoning.enabled.then(|| {
                Arc::new(SchemaLineageTracker::new(
                    config.schema_poisoning.mutation_threshold,
                    config.schema_poisoning.min_observations,
                    config.schema_poisoning.max_tracked_schemas,
                ))
            }),
            // Same parameters as the stdio proxy (vellaveto-proxy/src/main.rs).
            sampling_detector: config.sampling_detection.enabled.then(|| {
                Arc::new(SamplingDetector::with_config(
                    config.sampling_detection.max_requests_per_window,
                    config.sampling_detection.window_secs,
                    config.sampling_detection.max_prompt_length,
                    config.sampling_detection.allowed_models.clone(),
                    config.sampling_detection.block_sensitive_patterns,
                ))
            }),
            // Seeded from config, as on stdio (vellaveto-proxy/src/main.rs).
            shadow_agent: config
                .shadow_agent
                .enabled
                .then(|| Arc::new(ShadowAgentDetector::from_config(&config.shadow_agent))),
            deputy: config.deputy.enabled.then(|| {
                Arc::new(vellaveto_mcp::deputy_config::deputy_from_config(
                    &config.deputy,
                ))
            }),
        };

        if config.shadow_agent.enabled && config.shadow_agent.known_agents.is_empty() {
            tracing::warn!(
                "SECURITY: [shadow_agent] is enabled with no [[shadow_agent.known_agents]]; \
                 nothing registers an agent in this process, so the check cannot deny anything"
            );
        }
        if config.deputy.enabled && config.deputy.delegations.is_empty() {
            tracing::warn!(
                "SECURITY: [deputy] is enabled with no [[deputy.delegations]]; nothing registers \
                 a delegation in this process, so the check cannot deny anything"
            );
        }

        let enabled = managers.enabled_names();
        if enabled.is_empty() {
            tracing::info!("Config-gated detectors: none enabled");
        } else {
            tracing::info!("Config-gated detectors enabled: {}", enabled.join(", "));
        }
        for name in unenforced_but_enabled(config) {
            tracing::warn!(
                "SECURITY: [{name}] is enabled in config but is NOT enforced by \
                 vellaveto-http-proxy (HTTP, WebSocket, gRPC); see the README Limitations"
            );
        }
        managers
    }

    /// Names of the detectors that are active, for the startup log.
    pub fn enabled_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.circuit_breaker.is_some() {
            names.push("circuit_breaker");
        }
        if self.schema_lineage.is_some() {
            names.push("schema_poisoning");
        }
        if self.sampling_detector.is_some() {
            names.push("sampling_detection");
        }
        if self.shadow_agent.is_some() {
            names.push("shadow_agent");
        }
        if self.deputy.is_some() {
            names.push("deputy");
        }
        names
    }
}

/// Config sections that are enabled but that this proxy does not enforce.
pub fn unenforced_but_enabled(config: &PolicyConfig) -> Vec<&'static str> {
    let mut names = Vec::new();
    if config.step_up_auth.enabled {
        names.push("step_up_auth");
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_config_default_enables_none() {
        let config = PolicyConfig::default();
        let managers = SecurityManagers::from_config(&config);
        assert!(managers.enabled_names().is_empty());
        assert!(unenforced_but_enabled(&config).is_empty());
    }

    #[test]
    fn test_from_config_builds_the_enforced_detectors_when_enabled() {
        let mut config = PolicyConfig::default();
        config.circuit_breaker.enabled = true;
        config.schema_poisoning.enabled = true;
        config.sampling_detection.enabled = true;
        config.shadow_agent.enabled = true;
        config.deputy.enabled = true;
        let managers = SecurityManagers::from_config(&config);
        assert_eq!(
            managers.enabled_names(),
            vec![
                "circuit_breaker",
                "schema_poisoning",
                "sampling_detection",
                "shadow_agent",
                "deputy"
            ]
        );
    }

    #[test]
    fn test_from_config_enables_only_the_section_that_is_on() {
        let mut config = PolicyConfig::default();
        config.schema_poisoning.enabled = true;
        let managers = SecurityManagers::from_config(&config);
        assert_eq!(managers.enabled_names(), vec!["schema_poisoning"]);
    }

    #[test]
    fn test_unenforced_sections_are_named_not_built() {
        let mut config = PolicyConfig::default();
        config.step_up_auth.enabled = true;
        let managers = SecurityManagers::from_config(&config);
        assert!(managers.enabled_names().is_empty());
        assert_eq!(unenforced_but_enabled(&config), vec!["step_up_auth"]);
    }
}
