// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Copyright 2026 Paolo Vella
// SPDX-License-Identifier: MPL-2.0

package vellaveto

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// The server's EvaluationContext is deny_unknown_fields and keeps only agent_id
// from a client. SessionID, CallChain and Metadata used to be serialized, so any
// request that set one was rejected with 422. They are now json:"-".
// The matching server-side cases are in vellaveto-server's tower tests
// (evaluate_rejects_every_legacy_sdk_context_shape).

var serverAcceptedContextKeys = map[string]bool{"agent_id": true, "tenant_id": true}

func TestEvaluationContextMarshalsOnlyServerAcceptedFields(t *testing.T) {
	ec := EvaluationContext{
		SessionID: "s1",
		AgentID:   "a1",
		TenantID:  "t1",
		CallChain: []string{"read_file"},
		Metadata:  map[string]interface{}{"k": "v"},
	}
	raw, err := json.Marshal(ec)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for k := range got {
		if !serverAcceptedContextKeys[k] {
			t.Errorf("refused key %q on the wire: %s", k, raw)
		}
	}
	if got["agent_id"] != "a1" || got["tenant_id"] != "t1" {
		t.Errorf("accepted fields lost: %s", raw)
	}
}

func TestEvaluateSendsOnlyServerAcceptedContextFields(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"verdict":"Allow"}`))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Evaluate(context.Background(),
		Action{Tool: "filesystem", Function: "read_file"},
		&EvaluationContext{SessionID: "s1", AgentID: "a1", Metadata: map[string]interface{}{"k": "v"}},
		false)
	if err != nil {
		t.Fatal(err)
	}
	var req map[string]json.RawMessage
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatalf("bad request body %s: %v", body, err)
	}
	var ctx map[string]interface{}
	if err := json.Unmarshal(req["context"], &ctx); err != nil {
		t.Fatalf("bad context %s: %v", req["context"], err)
	}
	if len(ctx) != 1 || ctx["agent_id"] != "a1" {
		t.Errorf("context on the wire must be exactly {agent_id}, got %s", req["context"])
	}
}

func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	unsentContextWarnOnce = sync.Once{} // the warning is once-per-process
	fn()
	return buf.String()
}

func TestWarnUnsentContextFieldsFiresWhenSet(t *testing.T) {
	out := captureLog(t, func() {
		warnUnsentContextFields(&EvaluationContext{SessionID: "s1", AgentID: "a"})
	})
	if !strings.Contains(out, "SessionID") || !strings.Contains(out, "not sent") {
		t.Errorf("expected a warning naming SessionID, got %q", out)
	}
}

func TestWarnUnsentContextFieldsSilentWhenUnset(t *testing.T) {
	out := captureLog(t, func() {
		warnUnsentContextFields(&EvaluationContext{AgentID: "a", TenantID: "t"})
		warnUnsentContextFields(nil)
	})
	if out != "" {
		t.Errorf("a context with only accepted fields must not warn, got %q", out)
	}
}
