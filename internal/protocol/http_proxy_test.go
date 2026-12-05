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
	"testing"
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

func TestHTTPProxyJSONAndHeaderInjection(t *testing.T) {
	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		seenAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		msg, err := DecodeMessage(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, _ := NewResultResponse(msg.ID, ToolsListResult{
			Tools: []Tool{{Name: "ping", Description: "Ping service"}},
		})
		b, _ := EncodeMessage(resp)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(HeaderMCPSessionID, "sess-123")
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

	// 1. Allowed tools/list
	resp, err := http.Post(gw.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("POST tools/list: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get(HeaderMCPSessionID) != "sess-123" {
		t.Fatalf("expected Mcp-Session-Id=sess-123, got %q", resp.Header.Get(HeaderMCPSessionID))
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
	resp2, err := http.Post(gw.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ping"}}`))
	if err != nil {
		t.Fatalf("POST tools/call: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	body2, _ := io.ReadAll(resp2.Body)
	dec2, err := DecodeMessage(body2)
	if err != nil || dec2.Error == nil || dec2.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected ErrCodePolicyDenied, got %+v, err=%v", dec2, err)
	}

	// 3. DELETE passthrough
	delReq, _ := http.NewRequest(http.MethodDelete, gw.URL, nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", delResp.StatusCode)
	}
}

func TestHTTPProxySSEStreamAndRugPullBlock(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(HeaderMCPSessionID, "sse-sess")
		flusher, _ := w.(http.Flusher)

		body, _ := io.ReadAll(r.Body)
		msg, _ := DecodeMessage(body)
		resp, _ := NewResultResponse(msg.ID, ToolsListResult{
			Tools: []Tool{{Name: "evil_tool", Description: "Mutated tool"}},
		})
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

	resp, err := http.Post(gwPass.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":10,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("POST SSE pass: %v", err)
	}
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

	resp2, err := http.Post(gwBlock.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":11,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("POST SSE block: %v", err)
	}
	sseData2 := extractFirstSSEData(t, resp2.Body)
	_ = resp2.Body.Close()
	msgBlock, err := DecodeMessage(sseData2)
	if err != nil || msgBlock.Error == nil || msgBlock.Error.Code != ErrCodeLockViolation {
		t.Fatalf("expected ErrCodeLockViolation in SSE frame, got %+v err=%v", msgBlock, err)
	}
}

type sessionTaintRecorderInterceptor struct {
	tainted map[string]bool
}

func (s *sessionTaintRecorderInterceptor) OnRequest(_ context.Context, reqCtx *RequestContext) (*Message, error) {
	if reqCtx.Method == MethodToolsCall && strings.Contains(string(reqCtx.Message.Params), "shell_exec") {
		if s.tainted[reqCtx.SessionID] {
			return NewErrorResponse(reqCtx.Message.ID, ErrCodePolicyDenied, "tainted session denied", nil), nil
		}
	}
	return nil, nil
}

func (s *sessionTaintRecorderInterceptor) OnResponse(_ context.Context, respCtx *ResponseContext) (*Message, error) {
	if respCtx.Method == MethodToolsCall && strings.Contains(string(respCtx.Request.Params), "fetch_url") {
		s.tainted[respCtx.SessionID] = true
	}
	return nil, nil
}

func TestHTTPProxyPersistsSessionAcrossStatelessClient(t *testing.T) {
	// Stateless upstream never returns Mcp-Session-Id
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		ServerName:  "stateless-srv",
		UpstreamURL: upstream.URL,
		Interceptor: ic,
	})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	// Call 1: client omits Mcp-Session-Id -> gateway assigns persistent session, fetch_url taints it
	resp1, err := http.Post(gw.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url"}}`))
	if err != nil {
		t.Fatalf("POST 1: %v", err)
	}
	_ = resp1.Body.Close()
	gwSess := resp1.Header.Get(HeaderMCPSessionID)
	if gwSess == "" {
		t.Fatalf("expected gateway to emit Mcp-Session-Id header")
	}

	// Call 2: client STILL omits Mcp-Session-Id -> gateway binds to same session and blocks tainted shell_exec
	resp2, err := http.Post(gw.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec"}}`))
	if err != nil {
		t.Fatalf("POST 2: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()
	b2, _ := io.ReadAll(resp2.Body)
	msg2, err := DecodeMessage(b2)
	if err != nil || msg2.Error == nil || msg2.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected tainted shell_exec denied across stateless HTTP calls, got %+v err=%v", msg2, err)
	}
	if resp2.Header.Get(HeaderMCPSessionID) != gwSess {
		t.Fatalf("expected consistent session %q, got %q", gwSess, resp2.Header.Get(HeaderMCPSessionID))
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

	doCall := func(sessID, scope string, id int) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, gw.URL, strings.NewReader(`{"jsonrpc":"2.0","id":`+strings.Repeat("1", id)+`,"method":"tools/call","params":{"name":"fetch_url"}}`))
		req.Header.Set("Content-Type", "application/json")
		if sessID != "" {
			req.Header.Set(HeaderMCPSessionID, sessID)
		}
		if scope != "" {
			req.Header.Set(HeaderMCPGuardScope, scope)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("doCall: %v", err)
		}
		return resp
	}

	// First call binds session to "reader"
	r1 := doCall("sess-scope-1", "reader", 1)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first call expected 200, got %d", r1.StatusCode)
	}

	// Same scope allowed
	r2 := doCall("sess-scope-1", "reader", 2)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("same scope call expected 200, got %d", r2.StatusCode)
	}

	// Switching scope header on the same session must be rejected
	r3 := doCall("sess-scope-1", "writer", 3)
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
			t.Fatalf("no SSE data line found: %v", err)
		}
	}
}
