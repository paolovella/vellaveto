package vellaveto

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The bodies below were captured from a running `vellaveto serve --config
// examples/default.toml`, not written to match this client. The mocked tests
// elsewhere marshal this package's own structs, so they agree with the client
// by construction -- which is how Simulate, BatchEvaluate, ListPolicies and
// ListPendingApprovals came to fail on every real server while passing here.

const (
	realSimulateDeny     = `{"verdict":{"Deny":{"reason":"Parameter 'path' value triggered constraint (policy 'Block credential files')"}},"trace":{"policies_checked":1},"policies_checked":1,"duration_us":66}`
	realSimulateApproval = `{"verdict":{"RequireApproval":{"reason":"needs operator"}},"trace":{},"policies_checked":3,"duration_us":12}`
	realSimulateAllow    = `{"verdict":"Allow","trace":{},"policies_checked":5,"duration_us":9}`
	realBatch            = `{"results":[{"action_index":0,"verdict":"Allow","trace":{}},{"action_index":1,"verdict":{"Deny":{"reason":"Parameter 'path' value triggered constraint (policy 'Block credential files')"}},"trace":{}}],"summary":{"total":2,"allowed":1,"denied":1,"errors":0,"duration_us":34464}}`
	realPolicies         = `[{"id":"*:*:default-credential-block","name":"Block credential files","policy_type":{"Conditional":{"conditions":{"on_no_match":"continue","parameter_constraints":[]}}},"priority":300,"path_rules":null,"network_rules":null},{"id":"file:read:default-allow","name":"Allow file reads","policy_type":"Allow","priority":100,"path_rules":null,"network_rules":null}]`
	realApprovals        = `{"approvals":[{"action":{"function":"exec","parameters":{"command":"rm -rf /"},"tool":"shell"},"action_fingerprint":"38d3","created_at":"2026-11-30T19:00:00Z","expires_at":"2026-11-30T19:15:00Z","id":"bfe9c21e-8127-486f-a2ee-51b1367bcc2e","reason":"Parameter 'command' matches constraint","requested_by":null,"resolved_at":null,"resolved_by":null,"status":"Pending"}],"count":1,"total":1,"truncated":false}`
)

func rawServer(t *testing.T, body string, capture *[]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if capture != nil {
			b, _ := io.ReadAll(r.Body)
			*capture = b
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSimulateDecodesTheServersVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Verdict
		reason     string
	}{
		{"deny", realSimulateDeny, VerdictDeny, "Parameter 'path' value triggered constraint (policy 'Block credential files')"},
		{"require_approval", realSimulateApproval, VerdictRequireApproval, "needs operator"},
		{"allow", realSimulateAllow, VerdictAllow, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := mustNewClient(t, rawServer(t, tc.body, nil).URL)
			resp, err := c.Simulate(context.Background(), Action{Tool: "file", Function: "read"}, nil)
			if err != nil {
				t.Fatalf("Simulate: %v", err)
			}
			if resp.Verdict != tc.want || resp.Reason != tc.reason {
				t.Fatalf("got (%q, %q), want (%q, %q)", resp.Verdict, resp.Reason, tc.want, tc.reason)
			}
		})
	}
}

func TestSimulateRefusesAnAmbiguousVerdict(t *testing.T) {
	body := `{"verdict":{"Allow":{},"Deny":{"reason":"x"}},"trace":{},"policies_checked":1,"duration_us":1}`
	c := mustNewClient(t, rawServer(t, body, nil).URL)
	resp, err := c.Simulate(context.Background(), Action{Tool: "file"}, nil)
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	if resp.Verdict != VerdictDeny {
		t.Fatalf("ambiguous verdict resolved to %q, want deny", resp.Verdict)
	}
}

func TestBatchEvaluateDecodesTheServersVerdicts(t *testing.T) {
	var sent []byte
	c := mustNewClient(t, rawServer(t, realBatch, &sent).URL)
	resp, err := c.BatchEvaluate(context.Background(), []Action{{Tool: "file"}, {Tool: "file"}}, "")
	if err != nil {
		t.Fatalf("BatchEvaluate: %v", err)
	}
	if got := []Verdict{resp.Results[0].Verdict, resp.Results[1].Verdict}; got[0] != VerdictAllow || got[1] != VerdictDeny {
		t.Fatalf("verdicts = %v, want [allow deny]", got)
	}
	if resp.Results[1].Reason == "" {
		t.Fatal("deny reason dropped")
	}
	var req map[string]json.RawMessage
	if err := json.Unmarshal(sent, &req); err != nil {
		t.Fatal(err)
	}
	if _, ok := req["policy_config"]; ok {
		t.Fatalf("empty policyConfig was sent: %s", sent)
	}
}

// The server's simulator takes policy configs as TOML text and refuses
// anything else with 422; these methods used to send a JSON object.
func TestConfigMethodsSendTOMLText(t *testing.T) {
	const toml = "[[policies]]\nname = \"x\"\n"
	for _, tc := range []struct {
		name string
		call func(*Client) error
		keys []string
	}{
		{"ValidateConfig", func(c *Client) error {
			_, err := c.ValidateConfig(context.Background(), toml, true)
			return err
		}, []string{"config"}},
		{"DiffConfigs", func(c *Client) error {
			_, err := c.DiffConfigs(context.Background(), toml, toml)
			return err
		}, []string{"before", "after"}},
		{"BatchEvaluate", func(c *Client) error {
			_, err := c.BatchEvaluate(context.Background(), []Action{{Tool: "file"}}, toml)
			return err
		}, []string{"policy_config"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sent []byte
			c := mustNewClient(t, rawServer(t, `{}`, &sent).URL)
			if err := tc.call(c); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			var req map[string]json.RawMessage
			if err := json.Unmarshal(sent, &req); err != nil {
				t.Fatal(err)
			}
			for _, k := range tc.keys {
				var s string
				if err := json.Unmarshal(req[k], &s); err != nil || s != toml {
					t.Fatalf("%s = %s, want the TOML text as a JSON string", k, req[k])
				}
			}
		})
	}
}

func TestListPoliciesDecodesConditionalPolicies(t *testing.T) {
	c := mustNewClient(t, rawServer(t, realPolicies, nil).URL)
	ps, err := c.ListPolicies(context.Background())
	if err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	if len(ps) != 2 || ps[0].PolicyType != "Conditional" || ps[1].PolicyType != "Allow" || ps[0].Priority != 300 {
		t.Fatalf("got %+v", ps)
	}
}

func TestPolicyTypeRefusesAnAmbiguousVariant(t *testing.T) {
	var p PolicySummary
	err := json.Unmarshal([]byte(`{"id":"a","name":"a","policy_type":{"Allow":{},"Deny":{}},"priority":1}`), &p)
	if err == nil {
		t.Fatalf("decoded an ambiguous policy_type as %q", p.PolicyType)
	}
}

func TestListPendingApprovalsUnwrapsTheServersResponse(t *testing.T) {
	c := mustNewClient(t, rawServer(t, realApprovals, nil).URL)
	as, err := c.ListPendingApprovals(context.Background())
	if err != nil {
		t.Fatalf("ListPendingApprovals: %v", err)
	}
	if len(as) != 1 || as[0].ID != "bfe9c21e-8127-486f-a2ee-51b1367bcc2e" || as[0].Action.Tool != "shell" {
		t.Fatalf("got %+v", as)
	}
}

func TestListPendingApprovalsRefusesAnUnknownShape(t *testing.T) {
	c := mustNewClient(t, rawServer(t, `{"items":[]}`, nil).URL)
	if as, err := c.ListPendingApprovals(context.Background()); err == nil {
		t.Fatalf("unknown shape decoded as %+v, want an error", as)
	}
}

func TestReloadPoliciesReportsTheServersCount(t *testing.T) {
	c := mustNewClient(t, rawServer(t, `{"reloaded":7,"status":"ok"}`, nil).URL)
	r, err := c.ReloadPolicies(context.Background())
	if err != nil {
		t.Fatalf("ReloadPolicies: %v", err)
	}
	if r.Count != 7 || r.Status != "ok" {
		t.Fatalf("got %+v, want Count=7 Status=ok", r)
	}
}
