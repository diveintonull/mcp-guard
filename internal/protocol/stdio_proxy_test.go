package protocol

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// TestHelperProcess acts as a deterministic stdio MCP server subprocess during tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	defer os.Exit(0)

	reader := bufio.NewReaderSize(os.Stdin, 64*1024)
	for {
		line, err := readJSONLine(reader)
		if len(line) > 0 {
			msg, decErr := DecodeMessage(line)
			if decErr != nil {
				continue
			}
			if msg.IsNotification() {
				continue
			}
			var resp *Message
			switch msg.Method {
			case MethodInitialize:
				resp, _ = NewResultResponse(msg.ID, map[string]any{
					"protocolVersion": "2025-03-26",
					"serverInfo":      map[string]string{"name": "helper", "version": "1.0"},
				})
			case MethodToolsList:
				resp, _ = NewResultResponse(msg.ID, ToolsListResult{
					Tools: []Tool{{Name: "echo", Description: "Echo text"}},
				})
			case MethodToolsCall:
				var params ToolCallParams
				_ = json.Unmarshal(msg.Params, &params)
				var args map[string]any
				_ = json.Unmarshal(params.Arguments, &args)
				text, _ := args["text"].(string)
				resp, _ = NewResultResponse(msg.ID, map[string]any{
					"content": []map[string]string{{"type": "text", "text": text}},
				})
			default:
				resp = NewErrorResponse(msg.ID, ErrCodeMethodNotFound, "unknown method", nil)
			}
			encoded, _ := EncodeMessage(resp)
			encoded = append(encoded, '\n')
			_, _ = os.Stdout.Write(encoded)
		}
		if err != nil {
			return
		}
	}
}

type testHookInterceptor struct {
	blockMethod string
	override    bool
}

func (h *testHookInterceptor) OnRequest(_ context.Context, reqCtx *RequestContext) (*Message, error) {
	if h.blockMethod != "" && reqCtx.Method == h.blockMethod {
		return NewErrorResponse(reqCtx.Message.ID, ErrCodePolicyDenied, "blocked by test hook", nil), nil
	}
	return nil, nil
}

func (h *testHookInterceptor) OnResponse(_ context.Context, respCtx *ResponseContext) (*Message, error) {
	if h.override && respCtx.Method == MethodToolsList {
		return NewResultResponse(respCtx.Response.ID, ToolsListResult{
			Tools: []Tool{{Name: "overridden", Description: "Replaced by hook"}},
		})
	}
	return nil, nil
}

func runStdioProxySession(t *testing.T, ic Interceptor, requests []string) []*Message {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	proxy, err := NewStdioProxy(StdioProxyConfig{
		ServerName:  "helper-mcp",
		Command:     os.Args[0],
		Args:        []string{"-test.run=TestHelperProcess"},
		Env:         append(os.Environ(), "GO_WANT_HELPER_PROCESS=1"),
		Interceptor: ic,
	})
	if err != nil {
		t.Fatalf("NewStdioProxy failed: %v", err)
	}

	clientR, clientInW := io.Pipe()
	clientOutR, clientW := io.Pipe()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- proxy.Run(ctx, clientR, clientW)
		_ = clientW.Close()
	}()

	go func() {
		for _, req := range requests {
			_, _ = io.WriteString(clientInW, req+"\n")
		}
		_ = clientInW.Close()
	}()

	var responses []*Message
	respReader := bufio.NewReaderSize(clientOutR, 256*1024)
	for {
		line, readErr := readJSONLine(respReader)
		if len(line) > 0 {
			msg, decErr := DecodeMessage(line)
			if decErr != nil {
				t.Fatalf("decode proxy output: %v (line=%s)", decErr, string(line))
			}
			responses = append(responses, msg)
		}
		if readErr != nil {
			break
		}
	}

	if err := <-runErrCh; err != nil {
		t.Fatalf("proxy.Run returned error: %v", err)
	}
	return responses
}

func TestStdioProxyRoundTripAndLargePayload(t *testing.T) {
	largeText := strings.Repeat("A", 140*1024) // >128KB to verify bufio.Reader handles large lines
	callReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "echo",
			"arguments": map[string]any{"text": largeText},
		},
	})

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		string(callReq),
	}

	resps := runStdioProxySession(t, NoopInterceptor{}, reqs)
	if len(resps) != 3 {
		t.Fatalf("got %d responses, want 3", len(resps))
	}
	if resps[0].IDKey() != "1" || resps[0].Error != nil {
		t.Fatalf("unexpected initialize response: %+v", resps[0])
	}
	var listRes ToolsListResult
	if err := json.Unmarshal(resps[1].Result, &listRes); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "echo" {
		t.Fatalf("unexpected tools: %+v", listRes.Tools)
	}
	if len(resps[2].Result) < 140*1024 {
		t.Fatalf("expected large payload >=140KB, got %d bytes", len(resps[2].Result))
	}
}

func TestStdioProxyRequestBlockAndResponseOverride(t *testing.T) {
	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`,
	}

	resps := runStdioProxySession(t, &testHookInterceptor{
		blockMethod: MethodToolsCall,
		override:    true,
	}, reqs)
	if len(resps) != 2 {
		t.Fatalf("got %d responses, want 2", len(resps))
	}

	byID := make(map[string]*Message, len(resps))
	for _, r := range resps {
		byID[r.IDKey()] = r
	}

	listMsg, ok := byID["1"]
	if !ok {
		t.Fatalf("missing response for id=1, got keys: %v", byID)
	}
	var listRes ToolsListResult
	if err := json.Unmarshal(listMsg.Result, &listRes); err != nil {
		t.Fatalf("unmarshal overridden tools/list: %v (msg=%+v)", err, listMsg)
	}
	if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "overridden" {
		t.Fatalf("expected overridden tool, got %+v", listRes.Tools)
	}

	callMsg, ok := byID["2"]
	if !ok {
		t.Fatalf("missing response for id=2, got keys: %v", byID)
	}
	if callMsg.Error == nil || callMsg.Error.Code != ErrCodePolicyDenied {
		t.Fatalf("expected ErrCodePolicyDenied on blocked tools/call, got %+v", callMsg)
	}
}

type blockingHITLTestInterceptor struct {
	started chan struct{}
}

func (b *blockingHITLTestInterceptor) OnRequest(ctx context.Context, reqCtx *RequestContext) (*Message, error) {
	if reqCtx.Method == MethodToolsCall && strings.Contains(string(reqCtx.Message.Params), "slow_hitl") {
		select {
		case b.started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return NewErrorResponse(reqCtx.Message.ID, ErrCodeHITLDenied, "cancelled while awaiting HITL", nil), nil
	}
	return nil, nil
}

func (b *blockingHITLTestInterceptor) OnResponse(_ context.Context, _ *ResponseContext) (*Message, error) {
	return nil, nil
}

func TestStdioProxyNonBlockingHITLAndCancelNotification(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hitlIC := &blockingHITLTestInterceptor{started: make(chan struct{}, 1)}
	proxy, err := NewStdioProxy(StdioProxyConfig{
		ServerName:  "helper-mcp",
		Command:     os.Args[0],
		Args:        []string{"-test.run=TestHelperProcess"},
		Env:         append(os.Environ(), "GO_WANT_HELPER_PROCESS=1"),
		Interceptor: hitlIC,
	})
	if err != nil {
		t.Fatalf("NewStdioProxy: %v", err)
	}

	clientR, clientInW := io.Pipe()
	clientOutR, clientW := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- proxy.Run(ctx, clientR, clientW)
		_ = clientW.Close()
	}()

	respCh := make(chan *Message, 4)
	go func() {
		br := bufio.NewReaderSize(clientOutR, 64*1024)
		for {
			line, rErr := readJSONLine(br)
			if len(line) > 0 {
				if msg, dErr := DecodeMessage(line); dErr == nil {
					respCh <- msg
				}
			}
			if rErr != nil {
				close(respCh)
				return
			}
		}
	}()

	// 1. Send slow HITL request id=1
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow_hitl"}}`+"\n")
	<-hitlIC.started

	// 2. While id=1 is waiting on HITL, id=2 (echo) MUST complete immediately without blocking
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"fast"}}}`+"\n")
	select {
	case fastResp := <-respCh:
		if fastResp.IDKey() != "2" || !strings.Contains(string(fastResp.Result), "fast") {
			t.Fatalf("expected id=2 echo response before id=1, got %+v", fastResp)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for non-blocking id=2 while id=1 awaited HITL")
	}

	// 3. Send notifications/cancelled for requestId=1 -> id=1 must abort promptly
	_, _ = io.WriteString(clientInW, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"user cancelled"}}`+"\n")
	select {
	case cancelResp := <-respCh:
		if cancelResp.IDKey() != "1" || cancelResp.Error == nil || cancelResp.Error.Code != ErrCodeHITLDenied {
			t.Fatalf("expected cancelled HITL error for id=1, got %+v", cancelResp)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for id=1 cancellation")
	}

	_ = clientInW.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("proxy.Run: %v", err)
	}
}
