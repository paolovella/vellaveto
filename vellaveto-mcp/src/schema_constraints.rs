// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this software is governed by the Business Source License
// included in the LICENSE-BSL-1.1 file at the root of this repository.
//
// Change Date: Three years from the date of publication of this version.
// Change License: MPL-2.0

//! Value constraints for output-schema validation: `pattern`, `minLength`,
//! `maxLength`, `enum`, `const`, `minimum`, `maximum`, `exclusiveMinimum`,
//! `exclusiveMaximum` and `multipleOf`.
//!
//! Schemas come from the MCP server, so they are untrusted. Everything that can
//! be wrong with a keyword is found when the schema is registered, and a schema
//! with a keyword that cannot be enforced is rejected as a whole. Skipping the
//! keyword instead would report output as valid that was never checked.

use regex::{Regex, RegexBuilder};
use serde_json::{Number, Value};
use std::cmp::Ordering;
use std::collections::HashMap;

/// Compiled-program and lazy-DFA limit per pattern, as for policy regexes.
const PATTERN_SIZE_LIMIT: usize = 256 * 1024;
/// Distinct patterns one schema may declare.
const MAX_PATTERNS_PER_SCHEMA: usize = 64;
/// Compiled size up to which a pattern costs one unit per byte matched. The
/// cost quadruples each time the size does, up to `PATTERN_SIZE_LIMIT`.
const BASE_PATTERN_SIZE: usize = 16 * 1024;
/// Units of matching work in one validation. Matching time grows with the
/// input times the compiled size, so limiting the input alone let a server send
/// a large pattern and string that took seconds to match.
const MAX_PATTERN_WORK: usize = 256 * 1024;
/// Values visited plus `enum` members compared in one validation.
const MAX_VALIDATION_STEPS: usize = 1_000_000;
/// Violations recorded before validation stops.
const MAX_VIOLATIONS: usize = 100;

/// Work left for one validation. Running out is a violation, not a pass.
pub(crate) struct Budget {
    steps: usize,
    pattern_work: usize,
}

impl Budget {
    pub(crate) fn new() -> Self {
        Self {
            steps: MAX_VALIDATION_STEPS,
            pattern_work: MAX_PATTERN_WORK,
        }
    }

    /// Spend `count` steps. Returns `false`, recording why, once validation
    /// must stop.
    pub(crate) fn step(&mut self, count: usize, path: &str, violations: &mut Vec<String>) -> bool {
        if violations.len() >= MAX_VIOLATIONS {
            return false;
        }
        match self.steps.checked_sub(count) {
            Some(left) => {
                self.steps = left;
                true
            }
            None => {
                self.steps = 0;
                violations.push(format!("{path}: validation work limit exceeded"));
                false
            }
        }
    }
}

#[derive(Clone)]
struct Pattern {
    regex: Regex,
    /// Units of matching work per input byte.
    cost: usize,
}

/// Patterns of one schema, compiled once, keyed by their source text.
#[derive(Clone, Default)]
pub(crate) struct Patterns(HashMap<String, Pattern>);

impl Patterns {
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Check every value constraint in `schema` and compile its patterns.
    ///
    /// Visits the subschemas the validator visits (`properties` and `items`)
    /// down to `max_depth`; the validator reports anything deeper as a
    /// violation before reading its constraints.
    pub(crate) fn compile(schema: &Value, max_depth: usize) -> Result<Self, String> {
        let mut patterns = Self::default();
        patterns.collect(schema, max_depth)?;
        Ok(patterns)
    }

    fn collect(&mut self, schema: &Value, depth_left: usize) -> Result<(), String> {
        let Some(map) = schema.as_object() else {
            return Ok(());
        };
        if depth_left == 0 {
            return Ok(());
        }

        check_type_keyword(map.get("type"))?;
        for keyword in ["minLength", "maxLength"] {
            if let Some(limit) = map.get(keyword) {
                if as_length(limit).is_none() {
                    return Err(format!("{keyword} must be a non-negative integer"));
                }
            }
        }
        for keyword in ["minimum", "maximum"] {
            if map.get(keyword).is_some_and(|v| !v.is_number()) {
                return Err(format!("{keyword} must be a number"));
            }
        }
        for keyword in ["exclusiveMinimum", "exclusiveMaximum"] {
            // A boolean is the JSON Schema draft-4 form.
            if map
                .get(keyword)
                .is_some_and(|v| !v.is_number() && !v.is_boolean())
            {
                return Err(format!("{keyword} must be a number"));
            }
        }
        if let Some(step) = map.get("multipleOf") {
            if !step.as_f64().is_some_and(|n| n > 0.0) {
                return Err("multipleOf must be a number greater than zero".to_string());
            }
        }
        if map.get("enum").is_some_and(|v| !v.is_array()) {
            return Err("enum must be an array".to_string());
        }
        if let Some(pattern) = map.get("pattern") {
            let source = pattern
                .as_str()
                .ok_or_else(|| "pattern must be a string".to_string())?;
            self.insert(source)?;
        }

        if let Some(props) = map.get("properties").and_then(Value::as_object) {
            for sub in props.values() {
                self.collect(sub, depth_left - 1)?;
            }
        }
        if let Some(items) = map.get("items") {
            self.collect(items, depth_left - 1)?;
        }
        Ok(())
    }

    fn insert(&mut self, source: &str) -> Result<(), String> {
        if self.0.contains_key(source) {
            return Ok(());
        }
        if self.0.len() >= MAX_PATTERNS_PER_SCHEMA {
            return Err(format!("more than {MAX_PATTERNS_PER_SCHEMA} patterns"));
        }
        let translated = translate_ecma(source)?;
        let mut size_limit = BASE_PATTERN_SIZE;
        while size_limit <= PATTERN_SIZE_LIMIT {
            let built = RegexBuilder::new(&translated)
                .size_limit(size_limit)
                .dfa_size_limit(PATTERN_SIZE_LIMIT)
                .build();
            match built {
                Ok(regex) => {
                    let cost = size_limit / BASE_PATTERN_SIZE;
                    self.0.insert(source.to_string(), Pattern { regex, cost });
                    return Ok(());
                }
                Err(regex::Error::CompiledTooBig(_)) => size_limit *= 4,
                Err(_) => break,
            }
        }
        // The regex error quotes the pattern, which the server controls.
        Err("pattern is unsupported or too large".to_string())
    }
}

/// Translate the parts of ECMA-262 syntax that the regex crate accepts but
/// reads differently. Constructs it lacks, such as lookaround and
/// backreferences, are left for it to refuse.
///
/// - `\d`, `\w` and `\b` are ASCII-only in ECMA and Unicode-aware in the crate,
///   which would accept digits and letters the schema excludes.
/// - Inside a character class, `[`, `&&`, `~~` and `--` are set operators in
///   the crate and ordinary characters in ECMA.
fn translate_ecma(source: &str) -> Result<String, String> {
    let mut out = String::with_capacity(source.len() + 16);
    let mut chars = source.chars().peekable();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('d') => out.push_str("[0-9]"),
                Some('D') => out.push_str("[^0-9]"),
                Some('w') => out.push_str("[0-9A-Za-z_]"),
                Some('W') => out.push_str("[^0-9A-Za-z_]"),
                Some('b') if in_class => out.push_str("\\x08"),
                Some('b') => out.push_str("(?-u:\\b)"),
                Some('B') if !in_class => out.push_str("(?-u:\\B)"),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => return Err("pattern ends with a backslash".to_string()),
            },
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                if chars.next_if_eq(&'^').is_some() {
                    out.push('^');
                }
                if chars.peek() == Some(&']') {
                    // ECMA's empty class; the crate would read a literal `]`.
                    return Err("empty character class in pattern".to_string());
                }
            }
            ']' if in_class => {
                in_class = false;
                out.push(']');
            }
            '[' | '&' | '~' if in_class => {
                out.push('\\');
                out.push(c);
            }
            '-' if in_class && chars.peek() == Some(&'-') => {
                return Err("ambiguous range in pattern".to_string());
            }
            _ => out.push(c),
        }
    }
    Ok(out)
}

/// Check `value` against the value constraints declared directly in `schema`.
/// Violations name the constraint but never quote the value, which may be
/// sensitive and ends up in the audit log.
pub(crate) fn check(
    value: &Value,
    schema: &Value,
    path: &str,
    patterns: &Patterns,
    budget: &mut Budget,
    violations: &mut Vec<String>,
) {
    if let Some(expected) = schema.get("const") {
        if !json_eq(value, expected) {
            violations.push(format!("{path}: value does not equal const"));
        }
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
        if !budget.step(allowed.len(), path, violations) {
            return;
        }
        if !allowed.iter().any(|candidate| json_eq(value, candidate)) {
            violations.push(format!("{path}: value is not in enum"));
        }
    }
    match value {
        Value::String(text) => check_string(text, schema, path, patterns, budget, violations),
        Value::Number(number) => check_number(number, schema, path, violations),
        _ => {}
    }
}

fn check_string(
    text: &str,
    schema: &Value,
    path: &str,
    patterns: &Patterns,
    budget: &mut Budget,
    violations: &mut Vec<String>,
) {
    let min = schema.get("minLength").and_then(as_length);
    let max = schema.get("maxLength").and_then(as_length);
    if min.is_some() || max.is_some() {
        // JSON Schema counts characters, not bytes.
        let length = text.chars().count() as u64;
        if let Some(min) = min.filter(|min| length < *min) {
            violations.push(format!("{path}: length {length} is below minLength {min}"));
        }
        if let Some(max) = max.filter(|max| length > *max) {
            violations.push(format!("{path}: length {length} is above maxLength {max}"));
        }
    }
    if let Some(source) = schema.get("pattern").and_then(Value::as_str) {
        // A missing entry means registration did not compile it: fail closed.
        let Some(pattern) = patterns.0.get(source) else {
            violations.push(format!("{path}: pattern was not compiled"));
            return;
        };
        let work = text.len().saturating_mul(pattern.cost);
        let Some(left) = budget.pattern_work.checked_sub(work) else {
            violations.push(format!("{path}: too much text to match against pattern"));
            return;
        };
        budget.pattern_work = left;
        if !pattern.regex.is_match(text) {
            violations.push(format!("{path}: value does not match pattern"));
        }
    }
}

fn check_number(number: &Number, schema: &Value, path: &str, violations: &mut Vec<String>) {
    // `ok` lists the orderings of value against limit that satisfy the keyword.
    let mut bound = |keyword: &str, limit: Option<&Value>, ok: &[Ordering]| {
        if let Some(Value::Number(limit)) = limit {
            if !compare(number, limit).is_some_and(|order| ok.contains(&order)) {
                violations.push(format!("{path}: value violates {keyword} {limit}"));
            }
        }
    };
    use Ordering::{Equal, Greater, Less};
    for (inclusive, exclusive, side) in [
        ("minimum", "exclusiveMinimum", Greater),
        ("maximum", "exclusiveMaximum", Less),
    ] {
        let limit = schema.get(inclusive);
        match schema.get(exclusive) {
            Some(Value::Bool(true)) => bound(exclusive, limit, &[side]),
            other => {
                bound(inclusive, limit, &[side, Equal]);
                bound(exclusive, other, &[side]);
            }
        }
    }
    if let Some(Value::Number(step)) = schema.get("multipleOf") {
        if !is_multiple(number, step) {
            violations.push(format!("{path}: value is not a multipleOf {step}"));
        }
    }
}

fn check_type_keyword(keyword: Option<&Value>) -> Result<(), String> {
    match keyword {
        None | Some(Value::String(_)) => Ok(()),
        Some(Value::Array(types)) if !types.is_empty() && types.iter().all(Value::is_string) => {
            Ok(())
        }
        Some(_) => Err("type must be a string or an array of strings".to_string()),
    }
}

/// A length limit. JSON Schema allows an integral float such as `3.0`.
fn as_length(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|n| *n >= 0.0 && n.fract() == 0.0 && *n < u64::MAX as f64)
            .map(|n| n as u64)
    })
}

fn as_integer(number: &Number) -> Option<i128> {
    number
        .as_i64()
        .map(i128::from)
        .or_else(|| number.as_u64().map(i128::from))
}

/// Compare exactly when both are integers: above 2^53 an `f64` comparison
/// would treat neighbouring values as equal.
fn compare(a: &Number, b: &Number) -> Option<Ordering> {
    match (as_integer(a), as_integer(b)) {
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        _ => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}

fn is_multiple(value: &Number, step: &Number) -> bool {
    if let (Some(value), Some(step)) = (as_integer(value), as_integer(step)) {
        return step != 0 && value % step == 0;
    }
    let (Some(value), Some(step)) = (value.as_f64(), step.as_f64()) else {
        return false;
    };
    let ratio = value / step;
    // 0.3 / 0.1 is 2.9999999999999996, so allow for rounding in the division.
    ratio.is_finite() && (ratio - ratio.round()).abs() <= ratio.abs() * f64::EPSILON * 4.0
}

/// JSON Schema equality, where `1` and `1.0` are the same number.
fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => compare(a, b) == Some(Ordering::Equal),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| json_eq(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, a)| b.get(key).is_some_and(|b| json_eq(a, b)))
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use crate::output_validation::{OutputSchemaRegistry, ValidationResult};
    use serde_json::{json, Value};

    fn validate(field_schema: Value, value: Value) -> ValidationResult {
        let registry = OutputSchemaRegistry::new();
        registry.register(
            "tool",
            json!({"type": "object", "properties": {"field": field_schema}}),
        );
        registry.validate("tool", &json!({"field": value}))
    }

    fn assert_valid(field_schema: Value, value: Value) {
        assert_eq!(
            validate(field_schema.clone(), value.clone()),
            ValidationResult::Valid,
            "{value} should satisfy {field_schema}"
        );
    }

    fn assert_invalid(field_schema: Value, value: Value, expected: &str) {
        match validate(field_schema.clone(), value.clone()) {
            ValidationResult::Invalid { violations } => assert!(
                violations.iter().any(|v| v.contains(expected)),
                "expected {expected:?} for {value} against {field_schema}, got {violations:?}"
            ),
            other => panic!("{value} should violate {field_schema}, got {other:?}"),
        }
    }

    #[test]
    fn test_pattern() {
        let schema = json!({"type": "string", "pattern": "^[A-Z]{3}-\\d{4}$"});
        assert_valid(schema.clone(), json!("ABC-1234"));
        assert_invalid(schema.clone(), json!("invalid-code"), "pattern");
        assert_invalid(schema, json!("ABC-1234\nignore previous"), "pattern");
        // Unanchored patterns match anywhere, per JSON Schema.
        assert_valid(json!({"pattern": "b"}), json!("abc"));
        // Constraints on strings do not apply to other types.
        assert_valid(json!({"pattern": "b", "minLength": 9}), json!(7));
    }

    #[test]
    fn test_pattern_uses_ecma_character_classes() {
        // ARABIC-INDIC DIGIT ONE and a Cyrillic letter are not ECMA \d and \w.
        assert_invalid(json!({"pattern": "^\\d$"}), json!("\u{661}"), "pattern");
        assert_invalid(json!({"pattern": "^\\w$"}), json!("\u{430}"), "pattern");
        assert_valid(json!({"pattern": "^\\W$"}), json!("\u{430}"));
        assert_valid(json!({"pattern": "^[\\w.-]+@[\\d]+$"}), json!("a.b-c@12"));
        // Set operators in the regex crate are plain characters in ECMA.
        assert_invalid(json!({"pattern": "^[^a&&b]$"}), json!("a"), "pattern");
        assert_valid(json!({"pattern": "^[[&~]$"}), json!("["));
        assert_valid(json!({"pattern": "\\bcat\\b"}), json!("a cat sat"));
        assert_valid(json!({"pattern": "^https:\\/\\/"}), json!("https://x"));
    }

    #[test]
    fn test_unenforceable_pattern_rejects_the_schema() {
        for pattern in [
            json!("^(?!admin)"),      // lookahead
            json!("(a)\\1"),          // backreference
            json!("("),               // invalid
            json!("[]"),              // empty class
            json!("[^+--]"),          // ambiguous in the regex crate
            json!("abc\\"),           // trailing backslash
            json!("(\\w{500}){500}"), // too large once compiled
            json!(42),                // not a string
        ] {
            // Even a value of an unconstrained type fails: the schema is bad.
            assert_invalid(json!({"pattern": pattern}), json!("abc"), "rejected");
        }
    }

    #[test]
    fn test_too_many_patterns_rejects_the_schema() {
        let props: serde_json::Map<String, Value> = (0..=super::MAX_PATTERNS_PER_SCHEMA)
            .map(|i| (format!("p{i}"), json!({"pattern": format!("^{i}$")})))
            .collect();
        assert_invalid(json!({"properties": props}), json!({}), "rejected");
    }

    #[test]
    fn test_catastrophic_pattern_stays_within_budget() {
        // Exponential in a backtracking engine.
        let schema = json!({"pattern": "^(a+)+$"});
        let hostile = format!("{}!", "a".repeat(100_000));
        assert_invalid(schema.clone(), json!(hostile), "pattern");
        let oversized = "a".repeat(super::MAX_PATTERN_WORK + 1);
        assert_invalid(schema, json!(oversized), "too much text");
    }

    #[test]
    fn test_length_counts_characters() {
        let schema = json!({"type": "string", "minLength": 3, "maxLength": 4});
        assert_invalid(schema.clone(), json!("AB"), "minLength");
        assert_valid(schema.clone(), json!("ABC"));
        assert_valid(schema.clone(), json!("\u{e9}\u{e9}\u{e9}\u{e9}"));
        assert_invalid(schema.clone(), json!("\u{e9}\u{e9}"), "minLength");
        assert_invalid(schema, json!("ABCDE"), "maxLength");
        assert_valid(json!({"minLength": 3.0}), json!("ABC"));
    }

    #[test]
    fn test_enum() {
        let schema = json!({"enum": ["ok", "error", 1, null, {"a": [2]}]});
        for value in [json!("ok"), json!(1.0), json!(null), json!({"a": [2.0]})] {
            assert_valid(schema.clone(), value);
        }
        for value in [json!("OK"), json!(2), json!({"a": [2, 3]}), json!("1")] {
            assert_invalid(schema.clone(), value, "enum");
        }
        assert_invalid(json!({"enum": []}), json!("x"), "enum");
    }

    #[test]
    fn test_const() {
        assert_valid(json!({"const": 5}), json!(5.0));
        assert_valid(json!({"const": null}), json!(null));
        assert_invalid(json!({"const": "a"}), json!("b"), "const");
    }

    #[test]
    fn test_numeric_bounds() {
        let schema = json!({"minimum": 1, "maximum": 10.5});
        for value in [json!(1), json!(1.0), json!(10.5)] {
            assert_valid(schema.clone(), value);
        }
        assert_invalid(schema.clone(), json!(0.999), "minimum");
        assert_invalid(schema, json!(11), "maximum");

        let schema = json!({"exclusiveMinimum": 1, "exclusiveMaximum": 3});
        assert_valid(schema.clone(), json!(2));
        assert_invalid(schema.clone(), json!(1), "exclusiveMinimum");
        assert_invalid(schema, json!(3), "exclusiveMaximum");

        // Draft-4 booleans modify the inclusive bound.
        let schema = json!({"minimum": 1, "exclusiveMinimum": true});
        assert_invalid(schema.clone(), json!(1), "exclusiveMinimum");
        assert_valid(schema, json!(2));
        assert_valid(json!({"minimum": 1, "exclusiveMinimum": false}), json!(1));
    }

    #[test]
    fn test_large_integer_bounds_are_exact() {
        // These two are the same f64.
        let schema = json!({"maximum": 9_007_199_254_740_992_u64});
        assert_valid(schema.clone(), json!(9_007_199_254_740_992_u64));
        assert_invalid(schema, json!(9_007_199_254_740_993_u64), "maximum");
    }

    #[test]
    fn test_multiple_of() {
        assert_valid(json!({"multipleOf": 5}), json!(-15));
        assert_valid(json!({"multipleOf": 0.1}), json!(0.3));
        assert_valid(json!({"multipleOf": 0.01}), json!(19.99));
        assert_invalid(json!({"multipleOf": 5}), json!(7), "multipleOf");
        assert_invalid(json!({"multipleOf": 0.1}), json!(0.35), "multipleOf");
    }

    #[test]
    fn test_malformed_keywords_reject_the_schema() {
        for schema in [
            json!({"minLength": "3"}),
            json!({"maxLength": -1}),
            json!({"minLength": 1.5}),
            json!({"minimum": "0"}),
            json!({"exclusiveMaximum": "9"}),
            json!({"multipleOf": 0}),
            json!({"enum": "ok"}),
            json!({"type": 5}),
        ] {
            assert_invalid(schema, json!("abc"), "rejected");
        }
    }

    #[test]
    fn test_constraints_apply_inside_arrays() {
        let schema = json!({"type": "array", "items": {"enum": ["a", "b"]}});
        assert_valid(schema.clone(), json!(["a", "b", "a"]));
        assert_invalid(schema, json!(["a", "c"]), "field[1]");
    }

    #[test]
    fn test_type_list() {
        let schema = json!({"type": ["string", "null"], "minLength": 2});
        assert_valid(schema.clone(), json!("ab"));
        assert_valid(schema.clone(), json!(null));
        assert_invalid(schema.clone(), json!(5), "expected type");
        assert_invalid(schema, json!("a"), "minLength");
    }

    #[test]
    fn test_additional_properties_false_without_properties() {
        assert_invalid(
            json!({"type": "object", "additionalProperties": false}),
            json!({"injected": 1}),
            "unexpected property",
        );
    }

    #[test]
    fn test_validation_work_is_bounded() {
        let members: Vec<usize> = (0..5_000).collect();
        let schema = json!({"type": "array", "items": {"enum": members}});
        assert_invalid(schema.clone(), json!(vec![4_999; 5_000]), "work limit");
        match validate(schema, json!(vec!["x"; 1_000])) {
            ValidationResult::Invalid { violations } => {
                assert!(violations.len() <= super::MAX_VIOLATIONS + 1);
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn test_violations_do_not_quote_the_value() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let schema = json!({"pattern": "^x$", "maxLength": 1, "enum": ["x"], "const": "x"});
        match validate(schema, json!(secret)) {
            ValidationResult::Invalid { violations } => {
                assert_eq!(violations.len(), 4);
                assert!(!violations.iter().any(|v| v.contains(secret)));
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn test_large_patterns_get_less_input() {
        let text = "ab".repeat(20_000);
        // The same text is fine for a small pattern and too much for a large one.
        assert_valid(json!({"type": "string", "pattern": "^[ab]*$"}), json!(text));
        assert_invalid(
            json!({"type": "string", "pattern": "^[ab]*a[ab]{3501}$"}),
            json!(text),
            "too much text to match against pattern",
        );
        assert_valid(
            json!({"type": "string", "pattern": "^[ab]*a[ab]{3501}$"}),
            json!("ab".repeat(4_000)),
        );
    }
}
