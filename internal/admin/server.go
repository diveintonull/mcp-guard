package admin

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/trace"
)

//go:embed ui/index.html
var consoleHTML []byte

var overheadBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0}

// Server serves the embedded single-binary Web Security Console, live SSE event stream,
// HITL approval endpoints, and native Prometheus /metrics exposition.
type Server struct {
	Approver  *policy.QueueApprover
	OnReload  func() error
	AuthToken string

	mu             sync.RWMutex
	recent         []trace.Record
	maxRecent      int
	subs           map[chan trace.Record]struct{}
	reqCounts      map[string]uint64 // "decision|rule|tool" -> count
	bucketCounts   []uint64
	overheadSum    float64
	overheadCount  uint64
	totalCalls     atomic.Uint64
	blockedCalls   atomic.Uint64
	taintedSpans   atomic.Uint64
	redactedSpans  atomic.Uint64
	policyReloads  atomic.Uint64
}

// NewServer constructs an initialized Admin Server with a 256-bit random bearer token.
func NewServer(approver *policy.QueueApprover) *Server {
	return &Server{
		Approver:     approver,
		AuthToken:    policy.NewAuthToken(),
		maxRecent:    200,
		subs:         make(map[chan trace.Record]struct{}),
		reqCounts:    make(map[string]uint64),
		bucketCounts: make([]uint64, len(overheadBuckets)),
	}
}

// Publish ingests a trace Record, updates Prometheus metrics, and broadcasts to SSE subscribers.
func (s *Server) Publish(rec trace.Record) {
	if s == nil {
		return
	}
	s.totalCalls.Add(1)
	if rec.Decision != "ALLOW" && rec.Decision != "HITL_APPROVED" {
		s.blockedCalls.Add(1)
	}
	if rec.SessionTaint == "TAINTED" {
		s.taintedSpans.Add(1)
	}
	if len(rec.RedactedFields) > 0 {
		s.redactedSpans.Add(1)
	}

	key := rec.Decision + "|" + rec.PolicyRule + "|" + rec.Tool
	s.mu.Lock()
	s.reqCounts[key]++
	s.overheadSum += rec.GatewayOverheadMs
	s.overheadCount++
	for i, ub := range overheadBuckets {
		if rec.GatewayOverheadMs <= ub {
			s.bucketCounts[i]++
		}
	}
	s.recent = append(s.recent, rec)
	if len(s.recent) > s.maxRecent {
		s.recent = s.recent[len(s.recent)-s.maxRecent:]
	}
	subs := make([]chan trace.Record, 0, len(s.subs))
	for ch := range s.subs {
		subs = append(subs, ch)
	}
	s.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- rec:
		default:
		}
	}
}

// RecordPolicyReload increments the policy hot-reload counter.
func (s *Server) RecordPolicyReload() {
	if s != nil {
		s.policyReloads.Add(1)
	}
}

// Handler returns the HTTP handler for the security console and Prometheus /metrics.
// All routes enforce loopback Host validation; all API/metrics routes enforce Origin,
// Bearer token, and application/json Content-Type checks on mutating POST endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.guardHost(s.handleUI))
	mux.HandleFunc("/metrics", s.guardAuth(false, s.handleMetrics))
	mux.HandleFunc("/api/stats", s.guardAuth(false, s.handleStats))
	mux.HandleFunc("/api/events", s.guardAuth(false, s.handleEventsSSE))
	mux.HandleFunc("/api/hitl", s.guardAuth(false, s.handleHITLList))
	mux.HandleFunc("/api/hitl/", s.guardAuth(true, s.handleHITLDecide))
	mux.HandleFunc("/api/reload", s.guardAuth(true, s.handleReload))
	return mux
}

func (s *Server) guardHost(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := policy.ValidateLocalhostHost(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) guardAuth(requireJSONOnPost bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := policy.ValidateLocalhostHost(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := policy.ValidateOrigin(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := policy.ValidateBearerToken(r, s.AuthToken); err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-guard-admin"`)
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if requireJSONOnPost && r.Method == http.MethodPost {
			if err := policy.RequireJSONContentType(r); err != nil {
				http.Error(w, err.Error(), http.StatusUnsupportedMediaType)
				return
			}
		}
		next(w, r)
	}
}

// ListenAndServe runs the admin HTTP server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	if addr == "" {
		addr = "127.0.0.1:18099"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(consoleHTML)
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	pendingHITL := 0
	if s.Approver != nil {
		pendingHITL = len(s.Approver.ListPending())
	}
	s.mu.RLock()
	recentCopy := make([]trace.Record, len(s.recent))
	copy(recentCopy, s.recent)
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"total_calls":    s.totalCalls.Load(),
		"blocked_calls":  s.blockedCalls.Load(),
		"tainted_spans":  s.taintedSpans.Load(),
		"redacted_spans": s.redactedSpans.Load(),
		"pending_hitl":   pendingHITL,
		"policy_reloads": s.policyReloads.Load(),
		"recent":         recentCopy,
	})
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch := make(chan trace.Record, 64)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case rec := <-ch:
			if b, err := json.Marshal(rec); err == nil {
				_, _ = io.WriteString(w, "data: "+string(b)+"\n\n")
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleHITLList(w http.ResponseWriter, _ *http.Request) {
	if s.Approver == nil {
		writeJSON(w, http.StatusOK, []policy.ApprovalRequest{})
		return
	}
	writeJSON(w, http.StatusOK, s.Approver.ListPending())
}

func (s *Server) handleHITLDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.Approver == nil {
		http.Error(w, "HITL approver not configured", http.StatusServiceUnavailable)
		return
	}
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/hitl/"))
	var payload struct {
		Approved bool   `json:"approved"`
		By       string `json:"by"`
		Comment  string `json:"comment"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if ok := s.Approver.Resolve(id, policy.ApprovalDecision{
		Approved:  payload.Approved,
		By:        payload.By,
		Comment:   payload.Comment,
		DecidedAt: time.Now().UTC(),
	}); !ok {
		http.Error(w, fmt.Sprintf("approval request %q not found", id), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "approved": payload.Approved})
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.OnReload == nil {
		http.Error(w, "policy hot reload not configured", http.StatusServiceUnavailable)
		return
	}
	if err := s.OnReload(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.RecordPolicyReload()
	writeJSON(w, http.StatusOK, map[string]any{"reloaded": true, "policy_reloads": s.policyReloads.Load()})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder

	b.WriteString("# HELP mcp_guard_requests_total Total MCP tool calls evaluated by decision, rule, and tool.\n")
	b.WriteString("# TYPE mcp_guard_requests_total counter\n")
	s.mu.RLock()
	keys := make([]string, 0, len(s.reqCounts))
	for k := range s.reqCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 3)
		fmt.Fprintf(&b, "mcp_guard_requests_total{decision=%q,rule=%q,tool=%q} %d\n", parts[0], parts[1], parts[2], s.reqCounts[k])
	}
	buckets := append([]uint64(nil), s.bucketCounts...)
	ohSum := s.overheadSum
	ohCount := s.overheadCount
	s.mu.RUnlock()

	b.WriteString("# HELP mcp_guard_tainted_spans_total Total spans recorded under TAINTED session watermark.\n")
	b.WriteString("# TYPE mcp_guard_tainted_spans_total counter\n")
	fmt.Fprintf(&b, "mcp_guard_tainted_spans_total %d\n", s.taintedSpans.Load())

	b.WriteString("# HELP mcp_guard_redactions_total Total tool responses with secrets redacted.\n")
	b.WriteString("# TYPE mcp_guard_redactions_total counter\n")
	fmt.Fprintf(&b, "mcp_guard_redactions_total %d\n", s.redactedSpans.Load())

	b.WriteString("# HELP mcp_guard_policy_reloads_total Total atomic policy hot-reloads.\n")
	b.WriteString("# TYPE mcp_guard_policy_reloads_total counter\n")
	fmt.Fprintf(&b, "mcp_guard_policy_reloads_total %d\n", s.policyReloads.Load())

	pending := 0
	if s.Approver != nil {
		pending = len(s.Approver.ListPending())
	}
	b.WriteString("# HELP mcp_guard_hitl_pending Current number of pending HITL approval requests.\n")
	b.WriteString("# TYPE mcp_guard_hitl_pending gauge\n")
	fmt.Fprintf(&b, "mcp_guard_hitl_pending %d\n", pending)

	b.WriteString("# HELP mcp_guard_eval_overhead_ms Gateway hot-path overhead histogram in milliseconds.\n")
	b.WriteString("# TYPE mcp_guard_eval_overhead_ms histogram\n")
	for i, ub := range overheadBuckets {
		fmt.Fprintf(&b, "mcp_guard_eval_overhead_ms_bucket{le=\"%g\"} %d\n", ub, buckets[i])
	}
	fmt.Fprintf(&b, "mcp_guard_eval_overhead_ms_bucket{le=\"+Inf\"} %d\n", ohCount)
	fmt.Fprintf(&b, "mcp_guard_eval_overhead_ms_sum %.6f\n", ohSum)
	fmt.Fprintf(&b, "mcp_guard_eval_overhead_ms_count %d\n", ohCount)

	_, _ = io.WriteString(w, b.String())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
