package trace

import (
	"encoding/json"
	"testing"
)

func TestHashChainIntegrityAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{Dir: dir})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	rec.Record(Record{
		TraceID:      "chain_001",
		SpanID:       "sp_1",
		Server:       "mcp-a",
		Tool:         "read_file",
		Args:         json.RawMessage(`{"path":"./a.txt"}`),
		SessionTaint: "CLEAN",
		Decision:     "ALLOW",
		PolicyRule:   "tool_read_file_allow",
	})
	rec.Record(Record{
		TraceID:      "chain_001",
		SpanID:       "sp_2",
		Server:       "mcp-a",
		Tool:         "shell_exec",
		Args:         json.RawMessage(`{"cmd":"rm -rf /"}`),
		SessionTaint: "TAINTED",
		Decision:     "DENY",
		PolicyRule:   "tainted_shell_exec_deny",
	})
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	loaded, err := LoadTrace(dir, "chain_001")
	if err != nil {
		t.Fatalf("LoadTrace: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("expected 2 records, got %d", len(loaded))
	}

	verified, err := VerifyChain(loaded)
	if err != nil || verified != 2 {
		t.Fatalf("VerifyChain failed: verified=%d err=%v", verified, err)
	}

	// Tamper with decision in span 1 -> VerifyChain MUST detect it
	tampered := append([]Record(nil), loaded...)
	tampered[1].Decision = "ALLOW"
	if _, err := VerifyChain(tampered); err == nil {
		t.Fatalf("expected VerifyChain to detect modified Decision")
	}

	// Delete span 0 -> broken prev_hash MUST be detected
	deleted := []Record{loaded[1]}
	if _, err := VerifyChain(deleted); err == nil {
		t.Fatalf("expected VerifyChain to detect deleted span 0")
	}
}
