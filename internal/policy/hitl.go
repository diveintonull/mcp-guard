package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

type pendingApproval struct {
	req ApprovalRequest
	ch  chan ApprovalDecision
}

// QueueApprover implements Approver with an in-memory approval queue, HTTP API for CLI resolution,
// and an optional synchronous/async webhook notification channel.
type QueueApprover struct {
	Timeout    time.Duration
	WebhookURL string
	AuthToken  string
	Client     *http.Client
	OnPending  func(ApprovalRequest)

	mu      sync.Mutex
	pending map[string]pendingApproval
}

// NewQueueApprover creates a QueueApprover with fail-closed timeout enforcement
// and a randomly generated 256-bit bearer token for its HTTP API.
func NewQueueApprover(timeout time.Duration, webhookURL string) *QueueApprover {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &QueueApprover{
		Timeout:    timeout,
		WebhookURL: webhookURL,
		AuthToken:  NewAuthToken(),
		Client:     &http.Client{Timeout: 5 * time.Second},
		pending:    make(map[string]pendingApproval),
	}
}

// RequestApproval registers req, optionally notifies WebhookURL, and blocks until resolved or timed out.
func (q *QueueApprover) RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error) {
	if req.ID == "" {
		req.ID = NewHITLID()
	}
	if req.CreatedAt.IsZero() {
		req.CreatedAt = time.Now().UTC()
	}

	ch := make(chan ApprovalDecision, 1)
	q.mu.Lock()
	if q.pending == nil {
		q.pending = make(map[string]pendingApproval)
	}
	q.pending[req.ID] = pendingApproval{req: req, ch: ch}
	q.mu.Unlock()

	defer func() {
		q.mu.Lock()
		delete(q.pending, req.ID)
		q.mu.Unlock()
	}()

	if q.WebhookURL != "" {
		if dec, resolved := q.postWebhook(ctx, req); resolved {
			return dec, nil
		}
	}

	if q.OnPending != nil {
		q.OnPending(req)
	}

	timeout := q.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case dec := <-ch:
		if dec.DecidedAt.IsZero() {
			dec.DecidedAt = time.Now().UTC()
		}
		return dec, nil
	case <-timer.C:
		return ApprovalDecision{}, ErrHITLTimeout
	case <-ctx.Done():
		return ApprovalDecision{}, ctx.Err()
	}
}

func (q *QueueApprover) postWebhook(ctx context.Context, req ApprovalRequest) (ApprovalDecision, bool) {
	body, err := json.Marshal(req)
	if err != nil {
		return ApprovalDecision{}, false
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, q.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return ApprovalDecision{}, false
	}
	httpReq.Header.Set("Content-Type", "application/json")
	client := q.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return ApprovalDecision{}, false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return ApprovalDecision{}, false
	}
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil || len(bytes.TrimSpace(respBytes)) == 0 {
		return ApprovalDecision{}, false
	}
	var payload struct {
		Approved *bool  `json:"approved"`
		By       string `json:"by"`
		Comment  string `json:"comment"`
	}
	if err := json.Unmarshal(respBytes, &payload); err != nil || payload.Approved == nil {
		return ApprovalDecision{}, false
	}
	return ApprovalDecision{
		Approved:  *payload.Approved,
		By:        payload.By,
		Comment:   payload.Comment,
		DecidedAt: time.Now().UTC(),
	}, true
}

// ListPending returns all currently awaiting HITL approval requests ordered by creation time.
func (q *QueueApprover) ListPending() []ApprovalRequest {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]ApprovalRequest, 0, len(q.pending))
	for _, p := range q.pending {
		out = append(out, p.req)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// Resolve delivers an approval decision for id, returning false if id is not pending.
func (q *QueueApprover) Resolve(id string, dec ApprovalDecision) bool {
	if dec.DecidedAt.IsZero() {
		dec.DecidedAt = time.Now().UTC()
	}
	q.mu.Lock()
	p, ok := q.pending[id]
	q.mu.Unlock()
	if !ok {
		return false
	}
	select {
	case p.ch <- dec:
		return true
	default:
		return false
	}
}

// ServeHTTP exposes /approvals and /approvals/{id}/decide for CLI operator interaction,
// protected by Host (DNS rebinding), Origin (CSRF), Bearer token, and Content-Type checks.
func (q *QueueApprover) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := ValidateLocalhostHost(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := ValidateOrigin(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := ValidateBearerToken(r, q.AuthToken); err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-guard-hitl"`)
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/approvals":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"approvals": q.ListPending(),
		})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/approvals/") && strings.HasSuffix(r.URL.Path, "/decide"):
		if err := RequireJSONContentType(r); err != nil {
			http.Error(w, err.Error(), http.StatusUnsupportedMediaType)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/approvals/")
		id = strings.TrimSuffix(id, "/decide")
		if id == "" || strings.Contains(id, "/") {
			http.Error(w, "invalid approval id", http.StatusBadRequest)
			return
		}
		var body struct {
			Approved bool   `json:"approved"`
			By       string `json:"by"`
			Comment  string `json:"comment"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if body.By == "" {
			body.By = "cli-operator"
		}
		if !q.Resolve(id, ApprovalDecision{
			Approved: body.Approved,
			By:       body.By,
			Comment:  body.Comment,
		}) {
			http.Error(w, "approval request not found or already resolved", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "resolved", "id": id, "approved": body.Approved})
	default:
		http.NotFound(w, r)
	}
}

// StartServer starts the HITL approval HTTP endpoint on addr until ctx is cancelled.
func (q *QueueApprover) StartServer(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           q,
		ReadHeaderTimeout: 5 * time.Second,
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
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

// ListRemoteApprovals queries pending approvals from a running mcp-guard proxy HITL server.
func ListRemoteApprovals(ctx context.Context, baseURL, token string) ([]ApprovalRequest, error) {
	url := strings.TrimRight(baseURL, "/") + "/approvals"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("hitl server returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Approvals []ApprovalRequest `json:"approvals"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Approvals, nil
}

// DecideRemoteApproval submits an allow/deny decision to a running mcp-guard proxy HITL server.
func DecideRemoteApproval(ctx context.Context, baseURL, token, id string, approved bool, comment string) error {
	url := fmt.Sprintf("%s/approvals/%s/decide", strings.TrimRight(baseURL, "/"), id)
	body, _ := json.Marshal(map[string]any{
		"approved": approved,
		"by":       "cli-operator",
		"comment":  comment,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("hitl server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}
