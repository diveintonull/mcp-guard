package protocol_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/diveintonull/mcp-guard/internal/lockfile"
	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/protocol"
	"github.com/diveintonull/mcp-guard/internal/trace"
	"github.com/diveintonull/mcp-guard/internal/vault"
)

func BenchmarkCanonicalJSON(b *testing.B) {
	raw := json.RawMessage(`{"z":[3,1,2],"a":{"d":"<IMPORTANT>","b":42,"c":true},"m":"a&b"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := protocol.CanonicalJSON(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMessageCodec(b *testing.B) {
	raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./workspace/main.go"}}}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msg, err := protocol.DecodeMessage(raw)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := protocol.EncodeMessage(msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHTTPProxyOverhead(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer upstream.Close()

	cfg, err := policy.ParseConfig([]byte(`
version: "1"
tools:
  read_file:
    trust_level: trusted
    action: allow
    allowed_paths: ["./workspace"]
secrets:
  redact_in_response: true
`))
	if err != nil {
		b.Fatal(err)
	}

	rec, err := trace.NewRecorder(trace.RecorderConfig{
		Dir:           b.TempDir(),
		BufferSize:    8192,
		DisableSQLite: true,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = rec.Close() }()

	tt := policy.NewTaintTracker()
	broker := vault.NewBroker(cfg.Secrets, nil)
	chain := protocol.NewChainInterceptor(
		&lockfile.GuardInterceptor{BlockOnPoison: true},
		&policy.PolicyInterceptor{Engine: &policy.Engine{Config: cfg, Taint: tt}},
		&vault.RedactionInterceptor{Broker: broker, Enabled: true},
		&trace.TraceInterceptor{Recorder: rec, TraceID: "bench"},
	)

	proxy, err := protocol.NewHTTPProxy(protocol.HTTPProxyConfig{
		ServerName:  "bench_srv",
		UpstreamURL: upstream.URL,
		Interceptor: chain,
	})
	if err != nil {
		b.Fatal(err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	client := gw.Client()
	initResp, err := client.Post(gw.URL, "application/json", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`)))
	if err != nil {
		b.Fatal(err)
	}
	sessID := initResp.Header.Get(protocol.HeaderMCPSessionID)
	_, _ = io.Copy(io.Discard, initResp.Body)
	_ = initResp.Body.Close()

	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./workspace/app.py"}}}`)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req, reqErr := http.NewRequest(http.MethodPost, gw.URL, bytes.NewReader(payload))
			if reqErr != nil {
				b.Fatal(reqErr)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(protocol.HeaderMCPSessionID, sessID)
			resp, err := client.Do(req)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})
}
