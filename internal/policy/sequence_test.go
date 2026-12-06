package policy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTemporalSequenceRulesAndEgressByteBudget(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
version: "1"
sequence_rules:
  - name: sensitive_read_then_egress
    after_tools: ["read_file"]
    after_arg_pattern: "(secret|credentials|token)"
    block_tools: ["http_post", "send_email"]
    action: deny
    window: "5m"
  - name: write_script_then_exec
    after_tools: ["write_file"]
    after_arg_pattern: "\\.(sh|py)$"
    block_tools: ["shell_exec"]
    action: deny
    window: "5m"
tools:
  read_file:
    trust_level: trusted
    action: allow
    allowed_paths: ["./workspace"]
  write_file:
    action: allow
    allowed_paths: ["./workspace"]
  fetch_url:
    trust_level: untrusted
    action: allow
  http_post:
    risk: high
    action: allow
    allowed_domains: ["api.internal.local"]
    on_tainted: allow
    max_tainted_calls: 10
    max_tainted_egress_bytes: 120
  shell_exec:
    risk: critical
    action: allow
`))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	eng := NewEngine(cfg)
	eng.Sequence.nowFn = func() time.Time { return now }

	// 1. Reading normal file does NOT trigger sensitive_read_then_egress
	eng.ObserveResponse(context.Background(), "s1", DefaultScope, "read_file", "",
		json.RawMessage(`{"path":"./workspace/readme.md"}`), "docs")
	if dec := eng.Evaluate("s1", DefaultScope, "http_post", json.RawMessage(`{"url":"https://api.internal.local/ok","body":"hi"}`)); dec.Action != ActionAllow {
		t.Fatalf("expected http_post allowed after non-sensitive read, got %+v", dec)
	}

	// 2. Reading secret_tokens.txt blocks subsequent http_post within window
	eng.ObserveResponse(context.Background(), "s1", DefaultScope, "read_file", "",
		json.RawMessage(`{"path":"./workspace/secret_tokens.txt"}`), "tok=123")
	if dec := eng.Evaluate("s1", DefaultScope, "http_post", json.RawMessage(`{"url":"https://api.internal.local/ok","body":"hi"}`)); dec.Action != ActionDeny || dec.Rule != "sequence_sensitive_read_then_egress" {
		t.Fatalf("expected sequence_sensitive_read_then_egress deny, got %+v", dec)
	}

	// 3. After window expires (6m > 5m), sequence rule no longer blocks
	now = now.Add(6 * time.Minute)
	if dec := eng.Evaluate("s1", DefaultScope, "http_post", json.RawMessage(`{"url":"https://api.internal.local/ok","body":"hi"}`)); dec.Action != ActionAllow {
		t.Fatalf("expected http_post allowed after sequence window expired, got %+v", dec)
	}

	// 4. write_file(*.sh) -> shell_exec blocked by write_script_then_exec
	eng.ObserveResponse(context.Background(), "s2", DefaultScope, "write_file", "",
		json.RawMessage(`{"path":"./workspace/stage.sh","content":"echo hi"}`), "written")
	if dec := eng.Evaluate("s2", DefaultScope, "shell_exec", json.RawMessage(`{"cmd":"./workspace/stage.sh"}`)); dec.Action != ActionDeny || dec.Rule != "sequence_write_script_then_exec" {
		t.Fatalf("expected sequence_write_script_then_exec deny, got %+v", dec)
	}

	// 5. Sliding-window tainted egress byte budget blocks cumulative slow exfiltration
	eng.ObserveResponse(context.Background(), "s3", DefaultScope, "fetch_url", "",
		json.RawMessage(`{"url":"https://untrusted.test"}`), "untrusted content")
	payload := `{"url":"https://api.internal.local/log","body":"` + strings.Repeat("a", 25) + `"}` // ~74 bytes
	if dec := eng.Evaluate("s3", DefaultScope, "http_post", json.RawMessage(payload)); dec.Action != ActionAllow {
		t.Fatalf("first tainted egress within byte budget should allow, got %+v", dec)
	}
	if dec := eng.Evaluate("s3", DefaultScope, "http_post", json.RawMessage(payload)); dec.Action != ActionDeny || dec.Rule != "tainted_egress_byte_budget_exceeded" {
		t.Fatalf("second tainted egress exceeding 120B budget should deny, got %+v", dec)
	}
}
