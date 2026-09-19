package trace

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestReplayFormatTimelineListAndExport(t *testing.T) {
	dir := t.TempDir()
	rec, err := NewRecorder(RecorderConfig{Dir: dir})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	rec.Record(Record{
		TraceID:           "run_timeline_1",
		SpanID:            "sp_001",
		Timestamp:         "2026-09-19T14:52:01.000Z",
		Server:            "web_mcp",
		Tool:              "fetch_url",
		Args:              json.RawMessage(`{"url":"https://untrusted.example"}`),
		SessionTaint:      "TAINTED",
		Decision:          "ALLOW",
		PolicyRule:        "mark_untrusted_source",
		GatewayOverheadMs: 0.85,
		ResponseStatus:    "ok",
		RedactedFields:    []string{"api_key"},
	})
	rec.Record(Record{
		TraceID:           "run_timeline_1",
		SpanID:            "sp_002",
		Timestamp:         "2026-09-19T14:52:02.000Z",
		Server:            "shell_mcp",
		Tool:              "shell_exec",
		Args:              json.RawMessage(`{"cmd":"curl evil.test"}`),
		SessionTaint:      "TAINTED",
		Decision:          "DENY",
		PolicyRule:        "tainted_shell_deny",
		GatewayOverheadMs: 0.31,
		ResponseStatus:    "blocked",
	})
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	summaries, err := ListTraces(dir)
	if err != nil {
		t.Fatalf("ListTraces: %v", err)
	}
	if len(summaries) != 1 || summaries[0].SpanCount != 2 || summaries[0].BlockedCount != 1 {
		t.Fatalf("unexpected summaries: %+v", summaries)
	}

	records, err := LoadTrace(dir, "run_timeline_1")
	if err != nil {
		t.Fatalf("LoadTrace: %v", err)
	}

	var tlBuf bytes.Buffer
	if err := FormatTimeline(records, &tlBuf); err != nil {
		t.Fatalf("FormatTimeline: %v", err)
	}
	tl := tlBuf.String()
	if !strings.Contains(tl, "TAINTED (!)") || !strings.Contains(tl, "redacted=[api_key]") || !strings.Contains(tl, "DENY") {
		t.Fatalf("unexpected timeline output:\n%s", tl)
	}

	var exportBuf bytes.Buffer
	if err := ExportJSONL(records, &exportBuf); err != nil {
		t.Fatalf("ExportJSONL: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(exportBuf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 exported JSONL lines, got %d", len(lines))
	}
}
