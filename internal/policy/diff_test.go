package policy

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/diveintonull/mcp-guard/internal/trace"
)

func TestPolicyDiffShadowModeReplay(t *testing.T) {
	oldCfg, err := ParseConfig([]byte(`
version: "1"
tools:
  fetch_url:
    trust_level: untrusted
    action: allow
  send_email:
    risk: high
    action: allow
    on_tainted: hitl
  shell_exec:
    risk: critical
    action: allow
    on_tainted: allow
`))
	if err != nil {
		t.Fatalf("ParseConfig old: %v", err)
	}

	newCfg, err := ParseConfig([]byte(`
version: "1"
tools:
  fetch_url:
    trust_level: untrusted
    action: allow
  send_email:
    risk: high
    action: allow
    arg_rules:
      to: ["[^@\\s]+@company\\.internal"]
    allow_args: ["body"]
    on_tainted: deny
  shell_exec:
    risk: critical
    action: allow
    on_tainted: deny
`))
	if err != nil {
		t.Fatalf("ParseConfig new: %v", err)
	}

	records := []trace.Record{
		{TraceID: "t1", SpanID: "s1", Tool: "fetch_url", Args: json.RawMessage(`{"url":"https://ext.test"}`)},
		{TraceID: "t1", SpanID: "s2", Tool: "shell_exec", Args: json.RawMessage(`{"cmd":"ls"}`)},
		{TraceID: "t1", SpanID: "s3", Tool: "send_email", Args: json.RawMessage(`{"to":"x@evil.com","body":"hi"}`)},
		{TraceID: "t2", SpanID: "s4", Tool: "send_email", Args: json.RawMessage(`{"to":"bob@company.internal","body":"ok"}`)},
	}

	rep := DiffPoliciesOnTraces(oldCfg, newCfg, records)
	if rep.TotalReplayed != 4 {
		t.Fatalf("TotalReplayed = %d, want 4", rep.TotalReplayed)
	}
	// s2: ALLOW -> DENY (newly blocked), s3: HITL -> DENY (tightened)
	if rep.NewlyBlocked != 1 {
		t.Fatalf("NewlyBlocked = %d, want 1 (%+v)", rep.NewlyBlocked, rep)
	}
	if len(rep.Changes) != 2 {
		t.Fatalf("expected 2 changes, got %+v", rep.Changes)
	}

	var buf bytes.Buffer
	if err := FormatPolicyDiff(rep, &buf); err != nil {
		t.Fatalf("FormatPolicyDiff: %v", err)
	}
	if !strings.Contains(buf.String(), "newly_blocked=1") {
		t.Fatalf("unexpected formatted diff:\n%s", buf.String())
	}
}
