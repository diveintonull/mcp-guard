package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/diveintonull/mcp-guard/internal/lockfile"
	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/protocol"
	"github.com/diveintonull/mcp-guard/internal/trace"
	"github.com/diveintonull/mcp-guard/internal/vault"
)

type latencyStats struct {
	P50Ms float64 `json:"p50_ms"`
	P95Ms float64 `json:"p95_ms"`
	P99Ms float64 `json:"p99_ms"`
	RPS   float64 `json:"rps"`
}

type benchReport struct {
	Driver      string       `json:"driver"`
	Requests    int          `json:"requests"`
	Concurrency int          `json:"concurrency"`
	DirectE2E   latencyStats `json:"direct_e2e"`
	ProxiedE2E  latencyStats `json:"proxied_e2e"`
	Gateway     struct {
		RecordedSpans int     `json:"recorded_spans"`
		P50Ms         float64 `json:"p50_ms"`
		P95Ms         float64 `json:"p95_ms"`
		P99Ms         float64 `json:"p99_ms"`
		E2EDeltaP50Ms float64 `json:"e2e_delta_p50_ms"`
		E2EDeltaP95Ms float64 `json:"e2e_delta_p95_ms"`
		E2EDeltaP99Ms float64 `json:"e2e_delta_p99_ms"`
	} `json:"gateway_overhead"`
}

func percentile(sorted []float64, pct float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(pct/100.0*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return math.Round(sorted[idx]*1000) / 1000
}

func runLoad(client *http.Client, targetURL, sessionID string, total, concurrency int, payload []byte) latencyStats {
	// Warmup
	for range 40 {
		req, _ := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if sessionID != "" {
			req.Header.Set(protocol.HeaderMCPSessionID, sessionID)
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}

	latencies := make([]float64, total)
	var idx atomic.Int64
	var wg sync.WaitGroup
	startAll := time.Now()

	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= total {
					return
				}
				t0 := time.Now()
				req, _ := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(payload))
				req.Header.Set("Content-Type", "application/json")
				if sessionID != "" {
					req.Header.Set(protocol.HeaderMCPSessionID, sessionID)
				}
				resp, err := client.Do(req)
				if err != nil {
					panic(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					panic(fmt.Sprintf("unexpected status %d", resp.StatusCode))
				}
				latencies[i] = float64(time.Since(t0).Microseconds()) / 1000.0
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(startAll).Seconds()
	sort.Float64s(latencies)
	return latencyStats{
		P50Ms: percentile(latencies, 50),
		P95Ms: percentile(latencies, 95),
		P99Ms: percentile(latencies, 99),
		RPS:   math.Round((float64(total)/elapsed)*10) / 10,
	}
}

func main() {
	requests := flag.Int("requests", 3000, "total requests per phase")
	concurrency := flag.Int("concurrency", 64, "concurrent worker goroutines")
	policyPath := flag.String("policy", "configs/policy.example.yaml", "policy YAML path")
	outPath := flag.String("out", "", "optional JSON output file")
	flag.Parse()

	respBody := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(respBody)
	}))
	defer upstream.Close()

	cfg, err := policy.LoadConfig(*policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load policy: %v\n", err)
		os.Exit(1)
	}

	traceDir, err := os.MkdirTemp("", "mcp-guard-bench-*")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(traceDir) }()

	rec, err := trace.NewRecorder(trace.RecorderConfig{
		Dir:           traceDir,
		BufferSize:    8192,
		DisableSQLite: true,
	})
	if err != nil {
		panic(err)
	}

	eng := policy.NewEngine(cfg)
	broker := vault.NewBroker(cfg.Secrets, nil)
	chain := protocol.NewChainInterceptor(
		&lockfile.GuardInterceptor{BlockOnPoison: true},
		&policy.PolicyInterceptor{Engine: eng},
		&vault.RedactionInterceptor{Broker: broker, Enabled: true},
		&trace.TraceInterceptor{Recorder: rec, TraceID: "go_bench"},
	)

	proxy, err := protocol.NewHTTPProxy(protocol.HTTPProxyConfig{
		ServerName:      "bench_srv",
		UpstreamURL:     upstream.URL,
		Interceptor:     chain,
		OnSessionExpire: eng.ClearSession,
	})
	if err != nil {
		panic(err)
	}
	gw := httptest.NewServer(proxy)
	defer gw.Close()

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        *concurrency * 2,
			MaxIdleConnsPerHost: *concurrency * 2,
			IdleConnTimeout:     60 * time.Second,
			DisableCompression:  true,
		},
	}

	initReq, _ := http.NewRequest(http.MethodPost, gw.URL, bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`)))
	initReq.Header.Set("Content-Type", "application/json")
	initResp, err := client.Do(initReq)
	if err != nil {
		panic(err)
	}
	gwSess := initResp.Header.Get(protocol.HeaderMCPSessionID)
	_, _ = io.Copy(io.Discard, initResp.Body)
	_ = initResp.Body.Close()

	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./workspace/app.py"}}}`)

	direct := runLoad(client, upstream.URL, "", *requests, *concurrency, payload)
	proxied := runLoad(client, gw.URL, gwSess, *requests, *concurrency, payload)

	_ = rec.Close()
	records, err := trace.LoadTrace(traceDir, "go_bench")
	if err != nil {
		panic(err)
	}
	overheads := make([]float64, 0, len(records))
	for _, r := range records {
		overheads = append(overheads, r.GatewayOverheadMs)
	}
	sort.Float64s(overheads)

	rep := benchReport{
		Driver:      "pure_go_http_upstream",
		Requests:    *requests,
		Concurrency: *concurrency,
		DirectE2E:   direct,
		ProxiedE2E:  proxied,
	}
	rep.Gateway.RecordedSpans = len(overheads)
	rep.Gateway.P50Ms = percentile(overheads, 50)
	rep.Gateway.P95Ms = percentile(overheads, 95)
	rep.Gateway.P99Ms = percentile(overheads, 99)
	rep.Gateway.E2EDeltaP50Ms = math.Round(math.Max(0, proxied.P50Ms-direct.P50Ms)*1000) / 1000
	rep.Gateway.E2EDeltaP95Ms = math.Round(math.Max(0, proxied.P95Ms-direct.P95Ms)*1000) / 1000
	rep.Gateway.E2EDeltaP99Ms = math.Round(math.Max(0, proxied.P99Ms-direct.P99Ms)*1000) / 1000

	outBytes, _ := json.MarshalIndent(rep, "", "  ")
	outBytes = append(outBytes, '\n')
	if *outPath != "" {
		_ = os.MkdirAll(filepath.Dir(*outPath), 0o755)
		if err := os.WriteFile(*outPath, outBytes, 0o644); err != nil {
			panic(err)
		}
	}
	fmt.Print(string(outBytes))
}
