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
