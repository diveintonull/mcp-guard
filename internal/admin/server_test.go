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

	authReq := func(method, path string, body io.Reader, contentType string) *http.Request {
		req, _ := http.NewRequest(method, ts.URL+path, body)
		req.Header.Set("Authorization", "Bearer "+srv.AuthToken)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		return req
	}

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

	// 2. Connect SSE subscriber with Bearer token, publish record, verify real-time push
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+srv.AuthToken)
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

	// 3. Prometheus /metrics exposition (authenticated)
	respM, err := http.DefaultClient.Do(authReq(http.MethodGet, "/metrics", nil, ""))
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

	// 4. Live HITL approval via authenticated /api/hitl/{id}
	decCh := make(chan policy.ApprovalDecision, 1)
	go func() {
		dec, _ := approver.RequestApproval(context.Background(), policy.ApprovalRequest{
			ID: "hitl-ui-1", Server: "fs", Tool: "http_post", Rule: "tainted_http_post_hitl",
		})
		decCh <- dec
	}()

	time.Sleep(50 * time.Millisecond)
	body, _ := json.Marshal(map[string]any{"approved": true, "by": "admin", "comment": "ok"})
	postResp, err := http.DefaultClient.Do(authReq(http.MethodPost, "/api/hitl/hitl-ui-1", bytes.NewReader(body), "application/json"))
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

func TestAdminServerBlocksSelfApprovalCSRFAndDNSRebinding(t *testing.T) {
	approver := policy.NewQueueApprover(2*time.Second, "")
	srv := NewServer(approver)
	reloaded := false
	srv.OnReload = func() error { reloaded = true; return nil }
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Compromised agent on localhost without Bearer token cannot list or self-approve HITL or reload
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/hitl", ""},
		{http.MethodGet, "/api/stats", ""},
		{http.MethodGet, "/metrics", ""},
		{http.MethodPost, "/api/hitl/hitl-1", `{"approved":true}`},
		{http.MethodPost, "/api/reload", `{}`},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s: want 401, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 2. Form/text/plain Content-Type rejected (415) even with valid Bearer token
	reqCT, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/reload", strings.NewReader(`{}`))
	reqCT.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	reqCT.Header.Set("Content-Type", "text/plain")
	respCT, err := http.DefaultClient.Do(reqCT)
	if err != nil {
		t.Fatalf("POST /api/reload text/plain: %v", err)
	}
	_ = respCT.Body.Close()
	if respCT.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain Content-Type, got %d", respCT.StatusCode)
	}

	// 3. Cross-origin CSRF blocked (403)
	reqOrigin, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/reload", strings.NewReader(`{}`))
	reqOrigin.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	reqOrigin.Header.Set("Content-Type", "application/json")
	reqOrigin.Header.Set("Origin", "https://evil.example")
	respOrigin, err := http.DefaultClient.Do(reqOrigin)
	if err != nil {
		t.Fatalf("POST /api/reload cross-origin: %v", err)
	}
	_ = respOrigin.Body.Close()
	if respOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin Origin header, got %d", respOrigin.StatusCode)
	}

	// 4. DNS rebinding Host header blocked (403) directly against Handler
	rec := httptest.NewRecorder()
	reqRebind := httptest.NewRequest(http.MethodGet, "http://evil.rebind:18099/api/hitl", nil)
	reqRebind.Host = "evil.rebind:18099"
	reqRebind.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	srv.Handler().ServeHTTP(rec, reqRebind)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS rebinding Host header, got %d", rec.Code)
	}

	// 5. Valid authenticated JSON POST /api/reload succeeds
	reqOK, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/reload", strings.NewReader(`{}`))
	reqOK.Header.Set("Authorization", "Bearer "+srv.AuthToken)
	reqOK.Header.Set("Content-Type", "application/json")
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatalf("POST /api/reload valid: %v", err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !reloaded {
		t.Fatalf("expected 200 and reloaded=true, got status=%d reloaded=%v", respOK.StatusCode, reloaded)
	}
}
