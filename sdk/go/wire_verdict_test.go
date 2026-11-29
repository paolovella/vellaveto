// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

package vellaveto

import (
	"encoding/json"
	"testing"
)

// The server's Verdict is an externally tagged serde enum, so what actually
// arrives on the wire is a bare string for the unit variant and an object
// keyed by the variant name for the others:
//
//	"Allow"
//	{"Deny": {"reason": "Path blocked by policy"}}
//	{"RequireApproval": {"reason": "needs operator"}}
//
// parseVerdictField has handled both shapes for a while, but nothing tested it:
// every fixture in client_test.go used the flat {"verdict":"deny"} form, which
// this server never sends. The Python SDK was missing the object branch
// altogether and raised AttributeError on every deny, and its fixtures agreed
// with the client instead of the server, so its suite stayed green throughout.
// These cases exist so this SDK cannot regress into that state silently.
//
// The literals match vellaveto-types' own golden test,
// test_verdict_wire_shape_is_externally_tagged, which pins the Rust side.

const (
	wireAllow    = `"Allow"`
	wireDeny     = `{"Deny":{"reason":"Path blocked by policy"}}`
	wireApproval = `{"RequireApproval":{"reason":"needs operator"}}`
)

func TestParseVerdictFieldServerWireShapes(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantVerdic Verdict
		wantReason string
	}{
		{"allow bare string", wireAllow, VerdictAllow, ""},
		{"deny object form", wireDeny, VerdictDeny, "Path blocked by policy"},
		{"approval object form", wireApproval, VerdictRequireApproval, "needs operator"},
		// Flat form kept working for backward compatibility.
		{"flat lowercase deny", `"deny"`, VerdictDeny, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := parseVerdictField(json.RawMessage(tc.raw))
			if got != tc.wantVerdic {
				t.Fatalf("verdict: got %q, want %q", got, tc.wantVerdic)
			}
			if reason != tc.wantReason {
				t.Fatalf("reason: got %q, want %q", reason, tc.wantReason)
			}
		})
	}
}

// Anything not positively identified must come back Deny. Allow is the one
// answer a security client must never invent.
func TestParseVerdictFieldFailsClosed(t *testing.T) {
	for _, raw := range []string{
		`null`,
		`123`,
		`[]`,
		`["Deny"]`,
		`"denied_by_policy"`,
		`{}`,
		`{"Unknown":{"reason":"x"}}`,
		`{"Allow":{},"Deny":{}}`, // ambiguous: must not resolve to Allow
		`not json at all`,
	} {
		got, _ := parseVerdictField(json.RawMessage(raw))
		if got == VerdictAllow {
			t.Errorf("input %s resolved to Allow; it must fail closed", raw)
		}
	}
}

// A struct variant must not be mistaken for the unit variant, nor the reverse.
func TestParseVerdictFieldDistinguishesStringFromObject(t *testing.T) {
	if v, _ := parseVerdictField(json.RawMessage(wireAllow)); v != VerdictAllow {
		t.Fatalf("bare string Allow should be VerdictAllow, got %q", v)
	}
	if _, reason := parseVerdictField(json.RawMessage(wireDeny)); reason == "" {
		t.Fatal("object form must yield the nested reason, which is the only place the server puts it")
	}
}
