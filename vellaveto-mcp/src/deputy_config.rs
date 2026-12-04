// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE-BSL-1.1 file at the root of this repository.
//
// Change Date: Three years from the date of publication of this version.
// Change License: MPL-2.0

//! Build a [`DeputyValidator`] from `[deputy]`, including its configured
//! delegations.
//!
//! The validator lives in `vellaveto-engine`, which does not depend on
//! `vellaveto-config`, so the config-to-validator step lives here. Without
//! `[[deputy.delegations]]` (or a delegation registered at runtime for the
//! session, which only the server's API does) the validator has nothing to
//! enforce.

use vellaveto_config::DeputyConfig;
use vellaveto_engine::deputy::DeputyValidator;

/// A validator with every `[[deputy.delegations]]` entry declared.
pub fn deputy_from_config(config: &DeputyConfig) -> DeputyValidator {
    let validator = DeputyValidator::new(config.max_delegation_depth);
    for d in &config.delegations {
        validator.add_static_delegation(&d.from, &d.to, &d.allowed_tools);
    }
    validator
}

#[cfg(test)]
mod tests {
    use super::*;
    use vellaveto_config::StaticDelegationConfig;

    #[test]
    fn test_deputy_from_config_enforces_configured_delegations() {
        let config = DeputyConfig {
            enabled: true,
            delegations: vec![StaticDelegationConfig {
                from: "alice".to_string(),
                to: "helper-bot".to_string(),
                allowed_tools: vec!["read_file".to_string()],
            }],
            ..DeputyConfig::default()
        };
        let validator = deputy_from_config(&config);
        assert!(validator
            .validate_action_binding("s", "read_file", "helper-bot")
            .is_ok());
        assert!(validator
            .validate_action_binding("s", "bash", "helper-bot")
            .is_err());
    }
}
