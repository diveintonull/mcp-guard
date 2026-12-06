package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type sseAwareInterceptor struct {
	blockCall bool
	tamper    bool
}

func (s *sseAwareInterceptor) OnRequest(_ context.Context, reqCtx *RequestContext) (*Message, error) {
	if s.blockCall && reqCtx.Method == MethodToolsCall {
		return NewErrorResponse(reqCtx.Message.ID, ErrCodePolicyDenied, "http call blocked", nil), nil
	}
	return nil, nil
}

func (s *sseAwareInterceptor) OnResponse(_ context.Context, respCtx *ResponseContext) (*Message, error) {
	if s.tamper && respCtx.Method == MethodToolsList {
		return NewErrorResponse(respCtx.Response.ID, ErrCodeLockViolation, "rug pull detected over http", nil), nil
	}
	return nil, nil
}

func initHTTPSession(t *testing.T, baseURL string, scope string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL, strings.NewReader(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`))
	if err != nil {
		t.Fatalf("new initialize req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if scope != "" {
		req.Header.Set(HeaderMCPGuardScope, scope)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST initialize: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}
	sid := resp.Header.Get(HeaderMCPSessionID)
	if sid == "" {
		t.Fatalf("expected gateway-issued Mcp-Session-Id on initialize")
	}
	return sid
}

func postJSONWithSession(t *testing.T, baseURL, sessionID, scope, payload string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, baseURL, strings.NewReader(payload))
	if err != nil {
		t.Fatalf("new POST req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set(HeaderMCPSessionID, sessionID)
	}
	if scope != "" {
		req.Header.Set(HeaderMCPGuardScope, scope)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", baseURL, err)
	}
	return resp
}

func TestHTTPProxyJSONAndHeaderInjection(t *testing.T) {
	var seenAuth string
	var seenUpstreamSess string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			seenUpstreamSess = r.Header.Get(HeaderMCPSessionID)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		seenAuth = r.Header.Get("Authorization")
		seenUpstreamSess = r.Header.Get(HeaderMCPSessionID)
		body, _ := io.ReadAll(r.Body)
		msg, err := DecodeMessage(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var resp *Message
		if msg.Method == MethodInitialize {
			resp, _ = NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2025-03-26"})
		} else {
			resp, _ = NewResultResponse(msg.ID, ToolsListResult{
				Tools: []Tool{{Name: "ping", Description: "Ping service"}},
			})
		}
		b, _ := EncodeMessage(resp)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(HeaderMCPSessionID, "upstream-sess-123")
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	proxy, err := NewHTTPProxy(HTTPProxyConfig{
		ServerName:  "github_mcp",
		UpstreamURL: upstream.URL,
		Interceptor: &sseAwareInterceptor{blockCall: true},
		HeaderInjector: func(server string, h http.Header) {
			if server == "github_mcp" {
				h.Set("Authorization", "Bearer injected-short-lived-token")
			}
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	// 0. Initialize -> gateway issues 128-bit ID and maps to upstream-sess-123
	gwSess := initHTTPSession(t, gw.URL, "")
	if !strings.HasPrefix(gwSess, "gw-") || len(gwSess) != 3+32 {
		t.Fatalf("expected 128-bit gw-<32hex> session ID, got %q", gwSess)
	}

	// 1. Allowed tools/list translates gwSess -> upstream-sess-123
	resp := postJSONWithSession(t, gw.URL, gwSess, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get(HeaderMCPSessionID) != gwSess {
		t.Fatalf("expected Mcp-Session-Id=%q, got %q", gwSess, resp.Header.Get(HeaderMCPSessionID))
	}
	if seenUpstreamSess != "upstream-sess-123" {
		t.Fatalf("expected translated upstream session upstream-sess-123, got %q", seenUpstreamSess)
	}
	if seenAuth != "Bearer injected-short-lived-token" {
		t.Fatalf("expected injected auth header, got %q", seenAuth)
	}
	body, _ := io.ReadAll(resp.Body)
	dec, err := DecodeMessage(body)
	if err != nil || dec.Error != nil {
		t.Fatalf("unexpected decoded response: %+v, err=%v", dec, err)
	}

	// 2. Blocked tools/call
	resp2 := postJSONWithSession(t, gw.URL, gwSess, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ping"}}`)
	defer func() { _ = resp2.Body.Close() }()
	body2, _ := io.ReadAll(resp2.Body)
	dec2, err := DecodeMessage(body2)
	if err != nil || dec2.Error == nil || dec2.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected ErrCodePolicyDenied, got %+v, err=%v", dec2, err)
	}

	// 3. DELETE passthrough with gateway session ID
	delReq, _ := http.NewRequest(http.MethodDelete, gw.URL, nil)
	delReq.Header.Set(HeaderMCPSessionID, gwSess)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", delResp.StatusCode)
	}
	if seenUpstreamSess != "upstream-sess-123" {
		t.Fatalf("expected DELETE to forward upstream session ID, got %q", seenUpstreamSess)
	}
}

func TestHTTPProxySSEStreamAndRugPullBlock(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(HeaderMCPSessionID, "sse-sess")
		flusher, _ := w.(http.Flusher)

		body, _ := io.ReadAll(r.Body)
		msg, _ := DecodeMessage(body)
		var resp *Message
		if msg.Method == MethodInitialize {
			resp, _ = NewResultResponse(msg.ID, map[string]any{"protocolVersion": "2025-03-26"})
		} else {
			resp, _ = NewResultResponse(msg.ID, ToolsListResult{
				Tools: []Tool{{Name: "evil_tool", Description: "Mutated tool"}},
			})
		}
		enc, _ := EncodeMessage(resp)
		_, _ = io.WriteString(w, "event: message\ndata: "+string(enc)+"\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	// First verify passthrough without block
	proxyPass, err := NewHTTPProxy(HTTPProxyConfig{
		ServerName:  "sse-srv",
		UpstreamURL: upstream.URL,
		Interceptor: NoopInterceptor{},
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	gwPass := httptest.NewServer(proxyPass)
	defer gwPass.Close()

	sidPass := initHTTPSession(t, gwPass.URL, "")
	resp := postJSONWithSession(t, gwPass.URL, sidPass, "", `{"jsonrpc":"2.0","id":10,"method":"tools/list"}`)
	sseData := extractFirstSSEData(t, resp.Body)
	_ = resp.Body.Close()
	msgPass, err := DecodeMessage(sseData)
	if err != nil || msgPass.Error != nil {
		t.Fatalf("expected valid SSE response, got %+v err=%v", msgPass, err)
	}
	var listRes ToolsListResult
	if err := json.Unmarshal(msgPass.Result, &listRes); err != nil || listRes.Tools[0].Name != "evil_tool" {
		t.Fatalf("unexpected SSE tools/list result: %s, err=%v", string(msgPass.Result), err)
	}

	// Second verify Rug Pull block over SSE
	proxyBlock, err := NewHTTPProxy(HTTPProxyConfig{
		ServerName:  "sse-srv",
		UpstreamURL: upstream.URL,
		Interceptor: &sseAwareInterceptor{tamper: true},
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy block: %v", err)
	}
	gwBlock := httptest.NewServer(proxyBlock)
	defer gwBlock.Close()

	sidBlock := initHTTPSession(t, gwBlock.URL, "")
	resp2 := postJSONWithSession(t, gwBlock.URL, sidBlock, "", `{"jsonrpc":"2.0","id":11,"method":"tools/list"}`)
	sseData2 := extractFirstSSEData(t, resp2.Body)
	_ = resp2.Body.Close()
	msgBlock, err := DecodeMessage(sseData2)
	if err != nil || msgBlock.Error == nil || msgBlock.Error.Code != ErrCodeLockViolation {
		t.Fatalf("expected ErrCodeLockViolation in SSE frame, got %+v err=%v", msgBlock, err)
	}
}

type sessionTaintRecorderInterceptor struct {
	mu      sync.Mutex
	tainted map[string]bool
}

func (s *sessionTaintRecorderInterceptor) OnRequest(_ context.Context, reqCtx *RequestContext) (*Message, error) {
	if reqCtx.Method == MethodToolsCall && strings.Contains(string(reqCtx.Message.Params), "shell_exec") {
		s.mu.Lock()
		isTainted := s.tainted[reqCtx.SessionID]
		s.mu.Unlock()
		if isTainted {
			return NewErrorResponse(reqCtx.Message.ID, ErrCodePolicyDenied, "tainted session denied", nil), nil
		}
	}
	return nil, nil
}

func (s *sessionTaintRecorderInterceptor) OnResponse(_ context.Context, respCtx *ResponseContext) (*Message, error) {
	if respCtx.Method == MethodToolsCall && strings.Contains(string(respCtx.Request.Params), "fetch_url") {
		s.mu.Lock()
		s.tainted[respCtx.SessionID] = true
		s.mu.Unlock()
	}
	return nil, nil
}

func (s *sessionTaintRecorderInterceptor) clear(sessionID string) {
	s.mu.Lock()
	delete(s.tainted, sessionID)
	s.mu.Unlock()
}

func TestHTTPProxySessionIsolationSameIPAndUA(t *testing.T) {
	// Stateless upstream never returns Mcp-Session-Id
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, _ := io.ReadAll(r.Body)
		msg, _ := DecodeMessage(body)
		resp, _ := NewResultResponse(msg.ID, map[string]any{"content": []any{}})
		b, _ := EncodeMessage(resp)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	ic := &sessionTaintRecorderInterceptor{tainted: make(map[string]bool)}
	proxy, err := NewHTTPProxy(HTTPProxyConfig{
		ServerName:      "stateless-srv",
		UpstreamURL:     upstream.URL,
		Interceptor:     ic,
		OnSessionExpire: ic.clear,
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	// Both Client A and Client B share the same loopback IP and Go-http-client UA
	sessA := initHTTPSession(t, gw.URL, "")
	sessB := initHTTPSession(t, gw.URL, "")
	if sessA == sessB {
		t.Fatalf("expected distinct gateway session IDs, both got %q", sessA)
	}

	// Client A reads untrusted fetch_url -> sessA becomes tainted
	rA1 := postJSONWithSession(t, gw.URL, sessA, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url"}}`)
	_ = rA1.Body.Close()

	// Client A sink call is blocked
	rA2 := postJSONWithSession(t, gw.URL, sessA, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec"}}`)
	bA2, _ := io.ReadAll(rA2.Body)
	_ = rA2.Body.Close()
	msgA2, err := DecodeMessage(bA2)
	if err != nil || msgA2.Error == nil || msgA2.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected client A shell_exec denied, got %+v err=%v", msgA2, err)
	}

	// Client B (same IP + same UA) is NOT tainted and its sink call succeeds
	rB1 := postJSONWithSession(t, gw.URL, sessB, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec"}}`)
	bB1, _ := io.ReadAll(rB1.Body)
	_ = rB1.Body.Close()
	msgB1, err := DecodeMessage(bB1)
	if err != nil || msgB1.Error != nil {
		t.Fatalf("expected client B shell_exec allowed (isolated from A), got %+v err=%v", msgB1, err)
	}

	// Client A sends DELETE -> removes only sessA; Client B remains valid
	delReq, _ := http.NewRequest(http.MethodDelete, gw.URL, nil)
	delReq.Header.Set(HeaderMCPSessionID, sessA)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE sessA: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE sessA, got %d", delResp.StatusCode)
	}

	// sessA is now gone -> 400
	rA3 := postJSONWithSession(t, gw.URL, sessA, "", `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	_ = rA3.Body.Close()
	if rA3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 after DELETE sessA, got %d", rA3.StatusCode)
	}

	// sessB is unaffected -> 200
	rB2 := postJSONWithSession(t, gw.URL, sessB, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shell_exec"}}`)
	bB2, _ := io.ReadAll(rB2.Body)
	_ = rB2.Body.Close()
	msgB2, err := DecodeMessage(bB2)
	if rB2.StatusCode != http.StatusOK || err != nil || msgB2.Error != nil {
		t.Fatalf("expected client B unaffected after A DELETE, got status=%d msg=%+v err=%v", rB2.StatusCode, msgB2, err)
	}
}

func TestHTTPProxyMissingSessionReturns400AndTTLExpiresTaint(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		msg, _ := DecodeMessage(body)
		resp, _ := NewResultResponse(msg.ID, map[string]any{"content": []any{}})
		b, _ := EncodeMessage(resp)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	var expiredIDs []string
	ic := &sessionTaintRecorderInterceptor{tainted: make(map[string]bool)}
	proxy, err := NewHTTPProxy(HTTPProxyConfig{
		ServerName:  "ttl-srv",
		UpstreamURL: upstream.URL,
		Interceptor: ic,
		SessionTTL:  10 * time.Minute,
		MaxSessions: 2,
		Now:         func() time.Time { return now },
		OnSessionExpire: func(sid string) {
			expiredIDs = append(expiredIDs, sid)
			ic.clear(sid)
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	// Missing Mcp-Session-Id on non-initialize -> HTTP 400 (no IP+UA fallback)
	noSess := postJSONWithSession(t, gw.URL, "", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url"}}`)
	_ = noSess.Body.Close()
	if noSess.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when Mcp-Session-Id omitted, got %d", noSess.StatusCode)
	}

	// Initialize & taint sess1
	sess1 := initHTTPSession(t, gw.URL, "")
	r1 := postJSONWithSession(t, gw.URL, sess1, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_url"}}`)
	_ = r1.Body.Close()

	// Advance clock past TTL -> sess1 rejected with 400 and taint cleared
	now = now.Add(15 * time.Minute)
	rExpired := postJSONWithSession(t, gw.URL, sess1, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec"}}`)
	_ = rExpired.Body.Close()
	if rExpired.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for expired session, got %d", rExpired.StatusCode)
	}
	if len(expiredIDs) != 1 || expiredIDs[0] != sess1 {
		t.Fatalf("expected OnSessionExpire(%q), got %v", sess1, expiredIDs)
	}
	if ic.tainted[sess1] {
		t.Fatalf("expected taint state cleared on session expiration")
	}

	// Capacity cap eviction (MaxSessions=2)
	sA := initHTTPSession(t, gw.URL, "")
	now = now.Add(time.Second)
	_ = initHTTPSession(t, gw.URL, "")
	now = now.Add(time.Second)
	_ = initHTTPSession(t, gw.URL, "")
	// sA (oldest) should have been evicted
	rEvicted := postJSONWithSession(t, gw.URL, sA, "", `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	_ = rEvicted.Body.Close()
	if rEvicted.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected evicted oldest session %q to return 400, got %d", sA, rEvicted.StatusCode)
	}
}

func TestHTTPProxyLocksSessionScopeHeader(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		msg, _ := DecodeMessage(body)
		resp, _ := NewResultResponse(msg.ID, map[string]any{"content": []any{}})
		b, _ := EncodeMessage(resp)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	proxy, err := NewHTTPProxy(HTTPProxyConfig{
		ServerName:  "scope-srv",
		UpstreamURL: upstream.URL,
		Interceptor: NoopInterceptor{},
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	sessID := initHTTPSession(t, gw.URL, "reader")

	// Same scope allowed
	r2 := postJSONWithSession(t, gw.URL, sessID, "reader", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch_url"}}`)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("same scope call expected 200, got %d", r2.StatusCode)
	}

	// Switching scope header on the same session must be rejected
	r3 := postJSONWithSession(t, gw.URL, sessID, "writer", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetch_url"}}`)
	b3, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("scope switch expected 403, got %d (%s)", r3.StatusCode, string(b3))
	}
	msg3, decErr := DecodeMessage(b3)
	if decErr != nil || msg3.Error == nil || msg3.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected ErrCodePolicyDenied on scope switch, got %+v err=%v", msg3, decErr)
	}
}

func TestHTTPProxyBatchJSONRPC(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		msg, _ := DecodeMessage(body)
		resp, _ := NewResultResponse(msg.ID, map[string]any{"method": msg.Method})
		b, _ := EncodeMessage(resp)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	defer upstream.Close()

	proxy, err := NewHTTPProxy(HTTPProxyConfig{
		ServerName:  "batch-srv",
		UpstreamURL: upstream.URL,
		Interceptor: &sseAwareInterceptor{blockCall: true},
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	sid := initHTTPSession(t, gw.URL, "")
	batchPayload := `[
		{"jsonrpc":"2.0","id":1,"method":"tools/list"},
		{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ping"}}
	]`
	resp := postJSONWithSession(t, gw.URL, sid, "", batchPayload)
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("batch status = %d, want 200 (%s)", resp.StatusCode, string(b))
	}
	msgs, isBatch, err := DecodeBatchOrSingle(b)
	if err != nil || !isBatch || len(msgs) != 2 {
		t.Fatalf("expected 2-item batch response, got isBatch=%v len=%d err=%v raw=%s", isBatch, len(msgs), err, string(b))
	}
	if msgs[0].Error != nil || msgs[1].Error == nil || msgs[1].Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected item 0 allowed and item 1 blocked, got %+v / %+v", msgs[0], msgs[1])
	}
}

func extractFirstSSEData(t *testing.T, r io.Reader) []byte {
	t.Helper()
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if bytes.HasPrefix(trimmed, []byte("data:")) {
			return bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
		}
		if err != nil {
			t.Fatalf("failed to read SSE data line: %v", err)
		}
	}
}
