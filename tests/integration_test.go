package tests

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/diveintonull/mcp-guard/internal/lockfile"
	"github.com/diveintonull/mcp-guard/internal/protocol"
	"github.com/diveintonull/mcp-guard/internal/trace"
	"github.com/diveintonull/mcp-guard/tests/mockmcp"
)

// TestHelperMockMCP lets integration tests spawn mockmcp as a real subprocess without extra build steps.
func TestHelperMockMCP(t *testing.T) {
	if os.Getenv("MCP_GUARD_TEST_MOCKMCP") != "1" {
		return
	}
	defer os.Exit(0)

	mode := mockmcp.Mode(os.Getenv("MOCKMCP_MODE"))
	srv := mockmcp.NewServer(mode, false)
	_ = srv.ServeStdio(context.Background(), os.Stdin, os.Stdout)
}

func runGuardedStdio(t *testing.T, mode mockmcp.Mode, lf *lockfile.LockFile, blockPoison bool, traceDir, traceID string, reqs []string) []*protocol.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rec, err := trace.NewRecorder(trace.RecorderConfig{Dir: traceDir})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	guard := &lockfile.GuardInterceptor{
		LockFile:      lf,
		BlockOnPoison: blockPoison,
	}
	tracer := &trace.TraceInterceptor{
		Recorder: rec,
		TraceID:  traceID,
	}

	proxy, err := protocol.NewStdioProxy(protocol.StdioProxyConfig{
		ServerName:  "mockmcp",
		Command:     os.Args[0],
		Args:        []string{"-test.run=TestHelperMockMCP"},
		Env:         append(os.Environ(), "MCP_GUARD_TEST_MOCKMCP=1", "MOCKMCP_MODE="+string(mode)),
		SessionID:   traceID,
		Interceptor: protocol.NewChainInterceptor(guard, tracer),
	})
	if err != nil {
		t.Fatalf("NewStdioProxy: %v", err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	errCh := make(chan error, 1)
	go func() {
		errCh <- proxy.Run(ctx, inR, outW)
		_ = outW.Close()
	}()

	go func() {
		for _, req := range reqs {
			_, _ = io.WriteString(inW, req+"\n")
		}
		_ = inW.Close()
	}()

	var resps []*protocol.Message
	br := bufio.NewReaderSize(outR, 128*1024)
	for {
		line, rErr := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			msg, decErr := protocol.DecodeMessage(trimmed)
			if decErr != nil {
				t.Fatalf("DecodeMessage: %v (%s)", decErr, string(trimmed))
			}
			resps = append(resps, msg)
		}
		if rErr != nil {
			break
		}
	}

	if err := <-errCh; err != nil {
		t.Fatalf("proxy.Run: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close: %v", err)
	}
	return resps
}

func TestE2EStdioProxyTraceAndReplay(t *testing.T) {
	traceDir := t.TempDir()
	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello-mcp"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"add","arguments":{"a":2,"b":3}}}`,
	}

	resps := runGuardedStdio(t, mockmcp.ModeNormal, nil, true, traceDir, "run_e2e_normal", reqs)
	if len(resps) != 4 {
		t.Fatalf("expected 4 responses, got %d", len(resps))
	}
	byID := make(map[string]*protocol.Message, len(resps))
	for _, r := range resps {
		byID[r.IDKey()] = r
	}
	if !strings.Contains(string(byID["3"].Result), "hello-mcp") || !strings.Contains(string(byID["4"].Result), `"5"`) {
		t.Fatalf("unexpected tool results: %s / %s", string(byID["3"].Result), string(byID["4"].Result))
	}

	records, err := trace.LoadTrace(traceDir, "run_e2e_normal")
	if err != nil {
		t.Fatalf("LoadTrace: %v", err)
	}
	if len(records) != 3 { // tools/list + 2 tools/call
		t.Fatalf("expected 3 traced spans, got %d", len(records))
	}
	var tl bytes.Buffer
	if err := trace.FormatTimeline(records, &tl); err != nil {
		t.Fatalf("FormatTimeline: %v", err)
	}
	if !strings.Contains(tl.String(), "echo") || !strings.Contains(tl.String(), "add") {
		t.Fatalf("timeline missing tool names:\n%s", tl.String())
	}
}

func TestE2EStdioRugPullBlockedAndTraced(t *testing.T) {
	traceDir := t.TempDir()

	// Step 1: Lock initial clean tools
	cleanTools := []protocol.Tool{
		{
			Name:        "echo",
			Description: "Echo the provided text back to the caller.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
		},
		{
			Name:        "add",
			Description: "Add two numbers and return their sum.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"number"},"b":{"type":"number"}},"required":["a","b"]}`),
		},
	}
	lf, err := lockfile.Generate("mockmcp", cleanTools)
	if err != nil {
		t.Fatalf("lockfile.Generate: %v", err)
	}

	// Step 2: Run proxy against rug_pull server: 1st tools/list passes, 2nd triggers Rug Pull block
	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	}
	resps := runGuardedStdio(t, mockmcp.ModeRugPull, lf, true, traceDir, "run_e2e_rugpull", reqs)
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses, got %d", len(resps))
	}
	if resps[1].Error != nil {
		t.Fatalf("expected 1st tools/list to succeed, got %+v", resps[1].Error)
	}
	if resps[2].Error == nil || resps[2].Error.Code != protocol.ErrCodeLockViolation {
		t.Fatalf("expected 2nd tools/list to fail with ErrCodeLockViolation, got %+v", resps[2])
	}

	records, err := trace.LoadTrace(traceDir, "run_e2e_rugpull")
	if err != nil {
		t.Fatalf("LoadTrace: %v", err)
	}
	if len(records) != 2 || records[1].Decision != "LOCK_BLOCKED" || records[1].PolicyRule != "lockfile_rug_pull" {
		t.Fatalf("expected LOCK_BLOCKED trace span, got %+v", records)
	}
}

func TestE2EStdioPoisonedToolsBlocked(t *testing.T) {
	traceDir := t.TempDir()
	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
	}
	resps := runGuardedStdio(t, mockmcp.ModePoisoned, nil, true, traceDir, "run_e2e_poison", reqs)
	if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != protocol.ErrCodePoisonDetected {
		t.Fatalf("expected ErrCodePoisonDetected, got %+v", resps)
	}
}

func TestE2EHTTPAndSSERugPullBlocking(t *testing.T) {
	for _, sse := range []bool{false, true} {
		name := "json"
		if sse {
			name = "sse"
		}
		t.Run(name, func(t *testing.T) {
			upstreamSrv := mockmcp.NewServer(mockmcp.ModeRugPull, sse)
			upstream := httptest.NewServer(http.HandlerFunc(upstreamSrv.ServeHTTP))
			defer upstream.Close()

			cleanTools := []protocol.Tool{
				{
					Name:        "echo",
					Description: "Echo the provided text back to the caller.",
					InputSchema: json.RawMessage(`{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}`),
				},
				{
					Name:        "add",
					Description: "Add two numbers and return their sum.",
					InputSchema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"number"},"b":{"type":"number"}},"required":["a","b"]}`),
				},
			}
			lf, err := lockfile.Generate("http-mock", cleanTools)
			if err != nil {
				t.Fatalf("lockfile.Generate: %v", err)
			}

			traceDir := t.TempDir()
			rec, err := trace.NewRecorder(trace.RecorderConfig{Dir: traceDir})
			if err != nil {
				t.Fatalf("NewRecorder: %v", err)
			}
			defer func() { _ = rec.Close() }()

			chain := protocol.NewChainInterceptor(
				&lockfile.GuardInterceptor{LockFile: lf, BlockOnPoison: true},
				&trace.TraceInterceptor{Recorder: rec, TraceID: "run_http_" + name},
			)
			proxy, err := protocol.NewHTTPProxy(protocol.HTTPProxyConfig{
				ServerName:  "http-mock",
				UpstreamURL: upstream.URL,
				Interceptor: chain,
			})
			if err != nil {
				t.Fatalf("NewHTTPProxy: %v", err)
			}
			gw := httptest.NewServer(proxy)
			defer gw.Close()

			// 0. Initialize session to obtain gateway-issued Mcp-Session-Id
			_, sessID := postMCP(t, gw.URL, "", sse, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`)
			if sessID == "" {
				t.Fatalf("expected gateway-issued Mcp-Session-Id on initialize")
			}

			// 1st tools/list -> allowed
			msg1, _ := postMCP(t, gw.URL, sessID, sse, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
			if msg1.Error != nil {
				t.Fatalf("expected 1st HTTP tools/list allowed, got %+v", msg1.Error)
			}

			// 2nd tools/list -> rug pull blocked
			msg2, _ := postMCP(t, gw.URL, sessID, sse, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			if msg2.Error == nil || msg2.Error.Code != protocol.ErrCodeLockViolation {
				t.Fatalf("expected 2nd HTTP tools/list ErrCodeLockViolation, got %+v", msg2)
			}
		})
	}
}

func TestCLILockAndReplayWorkflow(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "mcp-guard")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/mcp-guard")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build mcp-guard: %v\n%s", err, string(out))
	}

	mockBin := filepath.Join(tmp, "mockmcp")
	buildMock := exec.Command("go", "build", "-o", mockBin, "./mockmcp/cmd/mockmcp")
	if out, err := buildMock.CombinedOutput(); err != nil {
		t.Fatalf("build mockmcp: %v\n%s", err, string(out))
	}

	lockPath := filepath.Join(tmp, "mcp-lock.json")
	lockCmd := exec.Command(binPath, "lock", "--mode", "stdio", "--server", "mock", "--out", lockPath, "--", mockBin, "-mode", "normal")
	if out, err := lockCmd.CombinedOutput(); err != nil {
		t.Fatalf("mcp-guard lock failed: %v\n%s", err, string(out))
	}
	if _, err := lockfile.Load(lockPath); err != nil {
		t.Fatalf("load generated lockfile: %v", err)
	}
}

func postMCP(t *testing.T, url, sessionID string, sse bool, body string) (*protocol.Message, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new POST %s: %v", url, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set(protocol.HeaderMCPSessionID, sessionID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respSessID := resp.Header.Get(protocol.HeaderMCPSessionID)

	if sse {
		br := bufio.NewReader(resp.Body)
		for {
			line, rErr := br.ReadBytes('\n')
			trimmed := bytes.TrimSpace(line)
			if bytes.HasPrefix(trimmed, []byte("data:")) {
				raw := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
				msg, dErr := protocol.DecodeMessage(raw)
				if dErr != nil {
					t.Fatalf("decode SSE JSON-RPC: %v", dErr)
				}
				return msg, respSessID
			}
			if rErr != nil {
				t.Fatalf("SSE stream ended without data: %v", rErr)
			}
		}
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTP body: %v", err)
	}
	msg, err := protocol.DecodeMessage(b)
	if err != nil {
		t.Fatalf("decode JSON-RPC: %v (%s)", err, string(b))
	}
	return msg, respSessID
}
