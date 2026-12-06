package admin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/trace"
)

func TestAdminServerUIMetricsSSEAndHITL(t *testing.T) {
	approver := policy.NewQueueApprover(5*time.Second, "")
	srv := NewServer(approver)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Embedded HTML console served at /
	respUI, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	uiBody, _ := io.ReadAll(respUI.Body)
	_ = respUI.Body.Close()
	if respUI.StatusCode != http.StatusOK || !strings.Contains(string(uiBody), "mcp-guard") {
		t.Fatalf("expected embedded console HTML, got status=%d", respUI.StatusCode)
	}

	// 2. Connect SSE subscriber, publish record, verify real-time push
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/events", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /api/events: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()

	srv.Publish(trace.Record{
		TraceID:           "t1",
		SpanID:            "sp1",
		Server:            "fs",
		Tool:              "shell_exec",
		SessionTaint:      "TAINTED",
		Decision:          "DENY",
		PolicyRule:        "shell_ast_pipe_to_shell",
		GatewayOverheadMs: 0.042,
		RedactedFields:    []string{"github_token"},
	})

	br := bufio.NewReader(sseResp.Body)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "shell_ast_pipe_to_shell") {
		t.Fatalf("expected SSE event containing shell_ast_pipe_to_shell, got %q err=%v", line, err)
	}

	// 3. Prometheus /metrics exposition
	respM, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	metricsText, _ := io.ReadAll(respM.Body)
	_ = respM.Body.Close()
	for _, want := range []string{
		`mcp_guard_requests_total{decision="DENY",rule="shell_ast_pipe_to_shell",tool="shell_exec"} 1`,
		`mcp_guard_tainted_spans_total 1`,
		`mcp_guard_redactions_total 1`,
		`mcp_guard_eval_overhead_ms_count 1`,
	} {
		if !strings.Contains(string(metricsText), want) {
			t.Fatalf("expected %q in /metrics:\n%s", want, string(metricsText))
		}
	}

	// 4. Live HITL approval via /api/hitl/{id}
	decCh := make(chan policy.ApprovalDecision, 1)
	go func() {
		dec, _ := approver.RequestApproval(context.Background(), policy.ApprovalRequest{
			ID: "hitl-ui-1", Server: "fs", Tool: "http_post", Rule: "tainted_http_post_hitl",
		})
		decCh <- dec
	}()

	time.Sleep(50 * time.Millisecond)
	body, _ := json.Marshal(map[string]any{"approved": true, "by": "admin", "comment": "ok"})
	postResp, err := http.Post(ts.URL+"/api/hitl/hitl-ui-1", "application/json", bytes.NewReader(body))
	if err != nil || postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/hitl/hitl-ui-1 failed: resp=%+v err=%v", postResp, err)
	}
	_ = postResp.Body.Close()

	select {
	case dec := <-decCh:
		if !dec.Approved || dec.By != "admin" {
			t.Fatalf("unexpected HITL decision: %+v", dec)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for HITL decision")
	}
}
