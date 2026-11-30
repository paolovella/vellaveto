package vellaveto

// Contract tests against a real Vellaveto server.
//
// Every other test in this package mocks HTTP, so it can only show that the
// client agrees with itself. That is how Simulate, BatchEvaluate,
// ValidateConfig, DiffConfigs, ListPolicies and ListPendingApprovals failed on
// every real server while the suite stayed green.
//
// These drive the client against a running server with the expectations in
// sdk/contract/live-cases.json, which the Python, TypeScript and Java SDKs
// read too. CI starts the server in the sdk-live-contract workflow.
//
// Set VELLAVETO_LIVE_URL (and VELLAVETO_API_KEY) to run them. Without it they
// skip, unless VELLAVETO_LIVE_REQUIRED=1, in which case they fail.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type liveAction struct {
	Tool       string                 `json:"tool"`
	Function   string                 `json:"function"`
	Parameters map[string]interface{} `json:"parameters"`
}

func (a liveAction) toAction() Action {
	return Action{Tool: a.Tool, Function: a.Function, Parameters: a.Parameters}
}

type liveVerdictCase struct {
	Name           string            `json:"name"`
	Action         liveAction        `json:"action"`
	Context        map[string]string `json:"context"`
	Verdict        Verdict           `json:"verdict"`
	ReasonContains string            `json:"reason_contains"`
	ApprovalID     bool              `json:"approval_id"`
}

type liveCases struct {
	Evaluate []liveVerdictCase `json:"evaluate"`
	Simulate []liveVerdictCase `json:"simulate"`
	Batch    struct {
		Actions  []liveAction `json:"actions"`
		Verdicts []Verdict    `json:"verdicts"`
	} `json:"batch"`
	Validate struct {
		Config      string `json:"config"`
		Valid       bool   `json:"valid"`
		PolicyCount int    `json:"policy_count"`
	} `json:"validate"`
	Diff struct {
		Before   string   `json:"before"`
		After    string   `json:"after"`
		Modified []string `json:"modified"`
	} `json:"diff"`
	Policies struct {
		Count int               `json:"count"`
		Types map[string]string `json:"types"`
	} `json:"policies"`
	Reload struct {
		Count int `json:"count"`
	} `json:"reload"`
}

func liveClient(t *testing.T) (*Client, *liveCases) {
	t.Helper()
	url := os.Getenv("VELLAVETO_LIVE_URL")
	if url == "" {
		if os.Getenv("VELLAVETO_LIVE_REQUIRED") == "1" {
			t.Fatal("VELLAVETO_LIVE_REQUIRED=1 but VELLAVETO_LIVE_URL is not set")
		}
		t.Skip("VELLAVETO_LIVE_URL not set")
	}
	raw, err := os.ReadFile(filepath.Join("..", "contract", "live-cases.json"))
	if err != nil {
		t.Fatalf("read cases: %v", err)
	}
	var cases liveCases
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("parse cases: %v", err)
	}
	opts := []Option{}
	if key := os.Getenv("VELLAVETO_API_KEY"); key != "" {
		opts = append(opts, WithAPIKey(key))
	}
	c, err := NewClient(url, opts...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	// Unreachable is a failure here, never a skip.
	h, err := c.Health(context.Background())
	if err != nil || h.Status != "ok" {
		t.Fatalf("server not healthy: %+v %v", h, err)
	}
	return c, &cases
}

func checkVerdict(t *testing.T, tc liveVerdictCase, got Verdict, reason string) {
	t.Helper()
	if got != tc.Verdict {
		t.Fatalf("verdict = %q, want %q", got, tc.Verdict)
	}
	if tc.ReasonContains != "" && !strings.Contains(reason, tc.ReasonContains) {
		t.Fatalf("reason %q does not contain %q", reason, tc.ReasonContains)
	}
}

func TestLiveEvaluate(t *testing.T) {
	c, cases := liveClient(t)
	for _, tc := range cases.Evaluate {
		t.Run(tc.Name, func(t *testing.T) {
			var ec *EvaluationContext
			if tc.Context != nil {
				ec = &EvaluationContext{AgentID: tc.Context["agent_id"], TenantID: tc.Context["tenant_id"]}
			}
			r, err := c.Evaluate(context.Background(), tc.Action.toAction(), ec, false)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			checkVerdict(t, tc, r.Verdict, r.Reason)
			if tc.ApprovalID && r.ApprovalID == "" {
				t.Fatal("no approval_id")
			}
		})
	}
}

func TestLiveSimulate(t *testing.T) {
	c, cases := liveClient(t)
	for _, tc := range cases.Simulate {
		t.Run(tc.Name, func(t *testing.T) {
			r, err := c.Simulate(context.Background(), tc.Action.toAction(), nil)
			if err != nil {
				t.Fatalf("Simulate: %v", err)
			}
			checkVerdict(t, tc, r.Verdict, r.Reason)
		})
	}
}

func TestLiveBatchEvaluate(t *testing.T) {
	c, cases := liveClient(t)
	var actions []Action
	for _, a := range cases.Batch.Actions {
		actions = append(actions, a.toAction())
	}
	r, err := c.BatchEvaluate(context.Background(), actions, "")
	if err != nil {
		t.Fatalf("BatchEvaluate: %v", err)
	}
	if len(r.Results) != len(cases.Batch.Verdicts) {
		t.Fatalf("%d results, want %d", len(r.Results), len(cases.Batch.Verdicts))
	}
	for i, want := range cases.Batch.Verdicts {
		if r.Results[i].Verdict != want {
			t.Errorf("result %d verdict = %q, want %q", i, r.Results[i].Verdict, want)
		}
	}
}

func TestLiveValidateAndDiffConfigs(t *testing.T) {
	c, cases := liveClient(t)
	v, err := c.ValidateConfig(context.Background(), cases.Validate.Config, false)
	if err != nil {
		t.Fatalf("ValidateConfig: %v", err)
	}
	if v.Valid != cases.Validate.Valid || v.PolicyCount != cases.Validate.PolicyCount {
		t.Fatalf("validate = %+v", v)
	}
	d, err := c.DiffConfigs(context.Background(), cases.Diff.Before, cases.Diff.After)
	if err != nil {
		t.Fatalf("DiffConfigs: %v", err)
	}
	var names []string
	for _, m := range d.Modified {
		names = append(names, m.Name)
	}
	if strings.Join(names, ",") != strings.Join(cases.Diff.Modified, ",") {
		t.Fatalf("modified = %v, want %v", names, cases.Diff.Modified)
	}
}

func TestLivePoliciesAndReload(t *testing.T) {
	c, cases := liveClient(t)
	ps, err := c.ListPolicies(context.Background())
	if err != nil {
		t.Fatalf("ListPolicies: %v", err)
	}
	if len(ps) != cases.Policies.Count {
		t.Fatalf("%d policies, want %d", len(ps), cases.Policies.Count)
	}
	types := map[string]string{}
	for _, p := range ps {
		types[p.Name] = p.PolicyType
	}
	for name, want := range cases.Policies.Types {
		if types[name] != want {
			t.Errorf("%s policy_type = %q, want %q", name, types[name], want)
		}
	}
	r, err := c.ReloadPolicies(context.Background())
	if err != nil {
		t.Fatalf("ReloadPolicies: %v", err)
	}
	if r.Count != cases.Reload.Count {
		t.Fatalf("reload count = %d, want %d", r.Count, cases.Reload.Count)
	}
}

func TestLivePendingApprovals(t *testing.T) {
	c, cases := liveClient(t)
	var tc *liveVerdictCase
	for i := range cases.Evaluate {
		if cases.Evaluate[i].ApprovalID {
			tc = &cases.Evaluate[i]
		}
	}
	if tc == nil {
		t.Fatal("no approval case in live-cases.json")
	}
	r, err := c.Evaluate(context.Background(), tc.Action.toAction(), nil, false)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	pending, err := c.ListPendingApprovals(context.Background())
	if err != nil {
		t.Fatalf("ListPendingApprovals: %v", err)
	}
	for _, a := range pending {
		if a.ID == r.ApprovalID {
			return
		}
	}
	t.Fatalf("approval %q not in %d pending", r.ApprovalID, len(pending))
}
