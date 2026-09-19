package trace

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/diveintonull/mcp-guard/internal/protocol"
)

func TestRecorderWritesJSONLAndSQLiteWithEmptyRedactedArray(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{Dir: dir, BufferSize: 128})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	ok := rec.Record(Record{
		TraceID:           "run_20260919_001",
		SpanID:            "sp_001",
		Timestamp:         "2026-09-19T14:52:00.112Z",
		Server:            "sandbox_server",
		Tool:              "http_probe",
		Args:              json.RawMessage(`{"method":"GET","url":"http://target:8000/api/users/2"}`),
		SessionTaint:      "TAINTED",
		Decision:          "ALLOW",
		PolicyRule:        "sandbox_internal_only",
		GatewayOverheadMs: 1.42,
		ResponseStatus:    "ok",
	})
	if !ok {
		t.Fatalf("Record returned false")
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if rec.Dropped() != 0 {
		t.Fatalf("expected 0 dropped records, got %d", rec.Dropped())
	}

	jsonlBytes, err := os.ReadFile(filepath.Join(dir, "run_20260919_001.jsonl"))
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	if !strings.Contains(string(jsonlBytes), `"redacted_fields":[]`) {
		t.Fatalf("expected non-null redacted_fields:[], got %s", string(jsonlBytes))
	}

	loaded, err := LoadTrace(dir, "run_20260919_001")
	if err != nil {
		t.Fatalf("LoadTrace: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Tool != "http_probe" || loaded[0].RedactedFields == nil {
		t.Fatalf("unexpected loaded trace: %+v", loaded)
	}
}

func TestTraceInterceptorRecordsAllowedAndBlockedSpans(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{Dir: dir})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	ti := &TraceInterceptor{
		Recorder: rec,
		TraceID:  "run_ic_01",
		TaintLookup: func(sessionID string) string {
			return "TAINTED"
		},
	}

	req1 := &protocol.RequestContext{
		SessionID:  "s1",
		Server:     "srv",
		Method:     protocol.MethodToolsCall,
		Message:    &protocol.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: protocol.MethodToolsCall, Params: json.RawMessage(`{"name":"read_file","arguments":{"path":"README.md"}}`)},
		ReceivedAt: time.Now(),
		Metadata:   map[string]any{},
	}
	_, _ = ti.OnRequest(context.Background(), req1)
	_, _ = ti.OnResponse(context.Background(), &protocol.ResponseContext{
		SessionID:       "s1",
		Server:          "srv",
		Method:          protocol.MethodToolsCall,
		Request:         req1.Message,
		Response:        &protocol.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: json.RawMessage(`{"content":[]}`)},
		GatewayOverhead: 950 * time.Microsecond,
		Metadata:        map[string]any{"decision": "ALLOW", "policy_rule": "allow_workspace"},
	})

	req2 := &protocol.RequestContext{
		SessionID: "s1",
		Server:    "srv",
		Method:    protocol.MethodToolsCall,
		Message:   &protocol.Message{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: protocol.MethodToolsCall, Params: json.RawMessage(`{"name":"shell_exec","arguments":{"cmd":"env"}}`)},
		Metadata:  map[string]any{"decision": "DENY", "policy_rule": "tainted_shell_deny"},
	}
	ti.OnBlocked(context.Background(), req2, protocol.NewErrorResponse(json.RawMessage("2"), protocol.ErrCodePolicyDenied, "denied", nil), 420*time.Microsecond)

	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	loaded, err := LoadTrace(dir, "run_ic_01")
	if err != nil {
		t.Fatalf("LoadTrace: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("expected 2 spans, got %d", len(loaded))
	}
	if loaded[0].Decision != "ALLOW" || loaded[1].Decision != "DENY" || loaded[1].ResponseStatus != "blocked" {
		t.Fatalf("unexpected span decisions: %+v", loaded)
	}
}
