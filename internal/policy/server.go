package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SessionInitRequest initializes or resets a session on the policy decision server.
type SessionInitRequest struct {
	SessionID       string `json:"session_id"`
	UserPrompt      string `json:"user_prompt,omitempty"`
	TaskPolicyYAML  string `json:"task_policy_yaml,omitempty"`
	Reset           *bool  `json:"reset,omitempty"`
}

// EvaluateRequest is the JSON payload for POST /v1/evaluate.
type EvaluateRequest struct {
	SessionID string          `json:"session_id"`
	ScopeID   string          `json:"scope_id,omitempty"`
	Tool      string          `json:"tool"`
	Args      json.RawMessage `json:"args"`
}

// EvaluateResponse wraps a policy Decision with evaluation latency telemetry.
type EvaluateResponse struct {
	Decision
	OverheadMS float64 `json:"overhead_ms"`
}

// ObserveRequest is the JSON payload for POST /v1/observe.
type ObserveRequest struct {
	SessionID    string          `json:"session_id"`
	ScopeID      string          `json:"scope_id,omitempty"`
	Tool         string          `json:"tool"`
	SpanID       string          `json:"span_id,omitempty"`
	Args         json.RawMessage `json:"args,omitempty"`
	ResponseText string          `json:"response_text"`
}

// ObserveResponse reports updated taint level and optional secret redaction results.
type ObserveResponse struct {
	Taint        TaintLevel `json:"taint"`
	Redacted     bool       `json:"redacted"`
	RedactedText string     `json:"redacted_text"`
	OverheadMS   float64    `json:"overhead_ms"`
}

// DecisionServer exposes policy.Engine over HTTP (/v1/session, /v1/evaluate, /v1/observe)
// so external evaluation harnesses (such as official AgentDojo) execute the exact same
// Go engine, taint tracker, provenance graph, and secret redactor as the MCP proxy.
type DecisionServer struct {
	Engine    *Engine
	Redactor  func(text string) (string, bool)
	AuthToken string

	mu           sync.RWMutex
	taskPolicies map[string]*PolicyConfig
}

// NewDecisionServer creates a DecisionServer backed by engine, an optional response redactor,
// and an auto-generated 256-bit bearer token protecting all /v1/* endpoints.
func NewDecisionServer(engine *Engine, redactor func(string) (string, bool)) *DecisionServer {
	return &DecisionServer{
		Engine:       engine,
		Redactor:     redactor,
		AuthToken:    NewAuthToken(),
		taskPolicies: make(map[string]*PolicyConfig),
	}
}

// Handler returns the HTTP handler serving /healthz, /v1/session, /v1/evaluate, and /v1/observe.
// All routes enforce loopback Host validation; /v1/* routes enforce Origin, Bearer token,
// and application/json Content-Type checks.
func (s *DecisionServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.guardHost(s.handleHealthz))
	mux.HandleFunc("/v1/session", s.guardAuth(true, s.handleSession))
	mux.HandleFunc("/v1/session/", s.guardAuth(false, s.handleSessionByID))
	mux.HandleFunc("/v1/evaluate", s.guardAuth(true, s.handleEvaluate))
	mux.HandleFunc("/v1/observe", s.guardAuth(true, s.handleObserve))
	return mux
}

func (s *DecisionServer) guardHost(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := ValidateLocalhostHost(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *DecisionServer) guardAuth(requireJSONOnPost bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := ValidateLocalhostHost(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := ValidateOrigin(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if err := ValidateBearerToken(r, s.AuthToken); err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-guard-policy-server"`)
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if requireJSONOnPost && r.Method == http.MethodPost {
			if err := RequireJSONContentType(r); err != nil {
				http.Error(w, err.Error(), http.StatusUnsupportedMediaType)
				return
			}
		}
		next(w, r)
	}
}

// ListenAndServe runs the policy decision server until ctx is cancelled.
func (s *DecisionServer) ListenAndServe(ctx context.Context, addr string) error {
	if addr == "" {
		addr = "127.0.0.1:18100"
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

func (s *DecisionServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeServerJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *DecisionServer) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req SessionInitRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.SessionID) == "" {
		http.Error(w, "session_id is required", http.StatusBadRequest)
		return
	}

	shouldReset := req.Reset == nil || *req.Reset
	if shouldReset {
		s.Engine.ClearSession(req.SessionID)
		s.mu.Lock()
		delete(s.taskPolicies, req.SessionID)
		s.mu.Unlock()
	}

	if req.UserPrompt != "" {
		s.Engine.RecordUserPrompt(req.SessionID, req.UserPrompt)
	}

	narrowed := false
	if strings.TrimSpace(req.TaskPolicyYAML) != "" {
		ov, err := ParseTaskPolicyOverlay([]byte(req.TaskPolicyYAML))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		effCfg, err := NarrowPolicy(s.Engine.ConfigSnapshot(), ov)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.taskPolicies[req.SessionID] = effCfg
		s.mu.Unlock()
		narrowed = true
	}

	writeServerJSON(w, http.StatusOK, map[string]any{
		"session_id":      req.SessionID,
		"reset":           shouldReset,
		"prompt_recorded": req.UserPrompt != "",
		"task_narrowed":   narrowed,
	})
}

func (s *DecisionServer) handleSessionByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := strings.TrimPrefix(r.URL.Path, "/v1/session/")
	sid = strings.TrimSpace(sid)
	if sid == "" {
		http.Error(w, "session_id is required", http.StatusBadRequest)
		return
	}
	s.Engine.ClearSession(sid)
	s.mu.Lock()
	delete(s.taskPolicies, sid)
	s.mu.Unlock()
	writeServerJSON(w, http.StatusOK, map[string]string{"cleared": sid})
}

func (s *DecisionServer) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req EvaluateRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.SessionID) == "" || strings.TrimSpace(req.Tool) == "" {
		http.Error(w, "session_id and tool are required", http.StatusBadRequest)
		return
	}
	args := req.Args
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}

	start := time.Now()
	eng := s.engineForSession(req.SessionID)
	scopeID := normalizeScope(req.ScopeID)
	if scopeID != DefaultScope && eng.Taint != nil {
		isolated := eng.Config != nil && eng.Config.IsScopeIsolated(scopeID)
		eng.Taint.EnsureScope(req.SessionID, scopeID, !isolated)
	}
	dec := eng.Evaluate(req.SessionID, scopeID, req.Tool, args)
	overheadMS := float64(time.Since(start).Microseconds()) / 1000.0

	writeServerJSON(w, http.StatusOK, EvaluateResponse{
		Decision:   dec,
		OverheadMS: overheadMS,
	})
}

func (s *DecisionServer) handleObserve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ObserveRequest
	if err := decodeJSONBody(r.Body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.SessionID) == "" || strings.TrimSpace(req.Tool) == "" {
		http.Error(w, "session_id and tool are required", http.StatusBadRequest)
		return
	}

	start := time.Now()
	text := req.ResponseText
	redacted := false
	if s.Redactor != nil && text != "" {
		text, redacted = s.Redactor(text)
	}

	eng := s.engineForSession(req.SessionID)
	scopeID := normalizeScope(req.ScopeID)
	taint := eng.ObserveResponse(r.Context(), req.SessionID, scopeID, req.Tool, req.SpanID, req.Args, text)
	overheadMS := float64(time.Since(start).Microseconds()) / 1000.0

	writeServerJSON(w, http.StatusOK, ObserveResponse{
		Taint:        taint,
		Redacted:     redacted,
		RedactedText: text,
		OverheadMS:   overheadMS,
	})
}

func (s *DecisionServer) engineForSession(sessionID string) *Engine {
	s.mu.RLock()
	cfg, ok := s.taskPolicies[sessionID]
	s.mu.RUnlock()
	if !ok || cfg == nil {
		return s.Engine
	}
	eng := &Engine{
		Config:                 cfg,
		Taint:                  s.Engine.Taint,
		Provenance:             s.Engine.Provenance,
		Sequence:               s.Engine.Sequence,
		Approver:               s.Engine.Approver,
		SuspiciousResponseHook: s.Engine.SuspiciousResponseHook,
	}
	eng.ReloadConfig(cfg)
	return eng
}

func decodeJSONBody(r io.Reader, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r, 8*1024*1024))
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("decode json body: %w", err)
	}
	return nil
}

func writeServerJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
