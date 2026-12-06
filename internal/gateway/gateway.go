package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/diveintonull/mcp-guard/internal/lockfile"
	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/protocol"
	"github.com/diveintonull/mcp-guard/internal/sandbox"
	"github.com/diveintonull/mcp-guard/internal/trace"
	"github.com/diveintonull/mcp-guard/internal/vault"
	"gopkg.in/yaml.v3"
)

// UpstreamConfig defines one upstream MCP server aggregated by VirtualGateway.
type UpstreamConfig struct {
	Name        string   `yaml:"name"`
	Transport   string   `yaml:"transport"` // "http" | "stdio"
	URL         string   `yaml:"url"`
	Command     string   `yaml:"command"`
	Args        []string `yaml:"args"`
	Sandbox     bool     `yaml:"sandbox"`
	SandboxRW   []string `yaml:"sandbox_rw"`
	DenyNetwork bool     `yaml:"deny_network"`
}

// Config is the declarative YAML configuration for `mcp-guard gateway`.
type Config struct {
	Listen             string           `yaml:"listen"`
	NamespaceSeparator string           `yaml:"namespace_separator"`
	PolicyPath         string           `yaml:"policy_path"`
	LockPath           string           `yaml:"lock_path"`
	SessionTTL         string           `yaml:"session_ttl"`
	MaxSessions        int              `yaml:"max_sessions"`
	BlockPoison        *bool            `yaml:"block_poison"`
	Upstreams          []UpstreamConfig `yaml:"upstreams"`
}

// LoadConfig parses and validates a gateway YAML file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read gateway config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse gateway config %q: %w", path, err)
	}
	if cfg.NamespaceSeparator == "" {
		cfg.NamespaceSeparator = "__"
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 4096
	}
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("gateway config requires at least one upstream")
	}
	seen := make(map[string]bool, len(cfg.Upstreams))
	for i, u := range cfg.Upstreams {
		if strings.TrimSpace(u.Name) == "" {
			return nil, fmt.Errorf("upstreams[%d] requires non-empty name", i)
		}
		if seen[u.Name] {
			return nil, fmt.Errorf("duplicate upstream name %q", u.Name)
		}
		seen[u.Name] = true
		switch strings.ToLower(u.Transport) {
		case "http":
			if u.URL == "" {
				return nil, fmt.Errorf("upstream %q (http) requires url", u.Name)
			}
		case "stdio":
			if u.Command == "" {
				return nil, fmt.Errorf("upstream %q (stdio) requires command", u.Name)
			}
		default:
			return nil, fmt.Errorf("upstream %q has unsupported transport %q", u.Name, u.Transport)
		}
	}
	return &cfg, nil
}

// UpstreamBackend abstracts a single HTTP or stdio MCP server behind VirtualGateway.
type UpstreamBackend interface {
	Name() string
	ListTools(ctx context.Context) ([]protocol.Tool, error)
	CallTool(ctx context.Context, toolName string, rawArgs, rawMeta json.RawMessage) (*protocol.Message, error)
	Close() error
}

type gwSession struct {
	id         string
	boundScope string
	scopeBound bool
	lastSeen   time.Time
}

// VirtualGateway aggregates N upstream MCP servers behind one Streamable HTTP endpoint
// with namespaced tool routing, unified cross-server taint/provenance policy, and lock-free hot reload.
type VirtualGateway struct {
	sep         string
	backends    map[string]UpstreamBackend
	order       []string
	engine      *policy.Engine
	lockFile    *lockfile.LockFile
	blockPoison bool
	broker      *vault.Broker
	recorder    *trace.Recorder
	traceID     string
	policyPath  string
	onReload    func()

	sessionTTL  time.Duration
	maxSessions int
	sessMu      sync.Mutex
	sessions    map[string]*gwSession
	spanSeq     atomic.Uint64
	hitlSeq     atomic.Uint64
}

// Options configures a VirtualGateway instance.
type Options struct {
	NamespaceSeparator string
	Engine             *policy.Engine
	LockFile           *lockfile.LockFile
	BlockPoison        bool
	Broker             *vault.Broker
	Recorder           *trace.Recorder
	TraceID            string
	PolicyPath         string
	SessionTTL         time.Duration
	MaxSessions        int
	OnReload           func()
}

// NewVirtualGateway constructs a VirtualGateway over the given UpstreamBackends.
func NewVirtualGateway(backends []UpstreamBackend, opts Options) (*VirtualGateway, error) {
	if len(backends) == 0 {
		return nil, errors.New("virtual gateway requires at least one backend")
	}
	sep := opts.NamespaceSeparator
	if sep == "" {
		sep = "__"
	}
	ttl := opts.SessionTTL
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	maxSess := opts.MaxSessions
	if maxSess <= 0 {
		maxSess = 4096
	}
	eng := opts.Engine
	if eng == nil {
		eng = policy.NewEngine(nil)
	}
	tid := opts.TraceID
	if tid == "" {
		tid = fmt.Sprintf("gw_%s", time.Now().UTC().Format("20060102_150405"))
	}

	bMap := make(map[string]UpstreamBackend, len(backends))
	order := make([]string, 0, len(backends))
	for _, b := range backends {
		bMap[b.Name()] = b
		order = append(order, b.Name())
	}
	sort.Strings(order)

	return &VirtualGateway{
		sep:         sep,
		backends:    bMap,
		order:       order,
		engine:      eng,
		lockFile:    opts.LockFile,
		blockPoison: opts.BlockPoison,
		broker:      opts.Broker,
		recorder:    opts.Recorder,
		traceID:     tid,
		policyPath:  opts.PolicyPath,
		onReload:    opts.OnReload,
		sessionTTL:  ttl,
		maxSessions: maxSess,
		sessions:    make(map[string]*gwSession),
	}, nil
}

// ReloadPolicy atomically validates and swaps the live policy from path (or g.policyPath).
func (g *VirtualGateway) ReloadPolicy(path string) error {
	p := path
	if p == "" {
		p = g.policyPath
	}
	if p == "" {
		return errors.New("no policy path configured for reload")
	}
	newCfg, err := policy.LoadConfig(p)
	if err != nil {
		return err
	}
	g.engine.ReloadConfig(newCfg)
	if g.onReload != nil {
		g.onReload()
	}
	return nil
}

// WatchPolicyFile polls policyPath mtime and atomically hot-reloads on change until ctx is cancelled.
func (g *VirtualGateway) WatchPolicyFile(ctx context.Context, path string, interval time.Duration) {
	if path == "" || interval <= 0 {
		return
	}
	var lastMod time.Time
	if st, err := os.Stat(path); err == nil {
		lastMod = st.ModTime()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			st, err := os.Stat(path)
			if err != nil {
				continue
			}
			if st.ModTime().After(lastMod) {
				if reloadErr := g.ReloadPolicy(path); reloadErr == nil {
					lastMod = st.ModTime()
				}
			}
		}
	}
}

// Close terminates all upstream backends cleanly.
func (g *VirtualGateway) Close() error {
	var firstErr error
	for _, b := range g.backends {
		if err := b.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ServeHTTP handles MCP Streamable HTTP POST and DELETE requests against the virtual gateway.
func (g *VirtualGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		sid := strings.TrimSpace(r.Header.Get(protocol.HeaderMCPSessionID))
		if sid == "" {
			http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
			return
		}
		g.sessMu.Lock()
		_, existed := g.sessions[sid]
		delete(g.sessions, sid)
		g.sessMu.Unlock()
		if !existed {
			http.Error(w, "unknown session", http.StatusBadRequest)
			return
		}
		g.engine.ClearSession(sid)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	msg, err := protocol.DecodeMessage(body)
	if err != nil {
		writeGWJSON(w, http.StatusOK, "", protocol.NewErrorResponse(nil, protocol.ErrCodeParseError, err.Error(), nil))
		return
	}

	headerScope := strings.TrimSpace(r.Header.Get(protocol.HeaderMCPGuardScope))
	if msg.Method == protocol.MethodInitialize {
		sid, genErr := g.createSession(headerScope)
		if genErr != nil {
			writeGWJSON(w, http.StatusInternalServerError, "", protocol.NewErrorResponse(msg.ID, protocol.ErrCodeInternalError, genErr.Error(), nil))
			return
		}
		resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":      "mcp-guard-gateway",
				"version":   "0.2.0",
				"upstreams": g.order,
			},
		})
		writeGWJSON(w, http.StatusOK, sid, resp)
		return
	}

	sid := strings.TrimSpace(r.Header.Get(protocol.HeaderMCPSessionID))
	if sid == "" {
		writeGWJSON(w, http.StatusBadRequest, "", protocol.NewErrorResponse(msg.ID, protocol.ErrCodeInvalidRequest, "missing Mcp-Session-Id header; call initialize first", nil))
		return
	}
	scopeID, lookupErr, scopeErr := g.lookupSession(sid, headerScope)
	if lookupErr != nil {
		writeGWJSON(w, http.StatusBadRequest, "", protocol.NewErrorResponse(msg.ID, protocol.ErrCodeInvalidRequest, lookupErr.Error(), nil))
		return
	}
	if scopeErr != nil {
		writeGWJSON(w, http.StatusForbidden, sid, protocol.NewErrorResponse(msg.ID, protocol.ErrCodePolicyDenied, scopeErr.Error(), map[string]any{"rule": "scope_change_rejected"}))
		return
	}

	if msg.Method == protocol.MethodNotificationsInitialized {
		w.Header().Set(protocol.HeaderMCPSessionID, sid)
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch msg.Method {
	case protocol.MethodToolsList:
		resp := g.handleToolsList(r.Context(), msg)
		writeGWJSON(w, http.StatusOK, sid, resp)
	case protocol.MethodToolsCall:
		resp := g.handleToolsCall(r.Context(), sid, scopeID, msg)
		writeGWJSON(w, http.StatusOK, sid, resp)
	case "ping":
		resp, _ := protocol.NewResultResponse(msg.ID, map[string]any{})
		writeGWJSON(w, http.StatusOK, sid, resp)
	default:
		writeGWJSON(w, http.StatusOK, sid, protocol.NewErrorResponse(msg.ID, protocol.ErrCodeMethodNotFound, "unsupported gateway method: "+msg.Method, nil))
	}
}

func (g *VirtualGateway) handleToolsList(ctx context.Context, req *protocol.Message) *protocol.Message {
	type resItem struct {
		server string
		tools  []protocol.Tool
		err    error
	}
	results := make([]resItem, len(g.order))
	var wg sync.WaitGroup
	for i, name := range g.order {
		wg.Add(1)
		go func(idx int, srv string) {
			defer wg.Done()
			tools, err := g.backends[srv].ListTools(ctx)
			results[idx] = resItem{server: srv, tools: tools, err: err}
		}(i, name)
	}
	wg.Wait()

	var aggregated []protocol.Tool
	for _, item := range results {
		if item.err != nil {
			continue
		}
		if g.lockFile != nil {
			if _, vErr := g.lockFile.Verify(item.server, item.tools); vErr != nil {
				continue // Rug-pull server quarantined out of aggregated catalog
			}
		}
		if g.blockPoison {
			if findings := lockfile.ScanTools(item.tools); lockfile.HasBlockingFindings(findings) {
				continue // Poisoned server excluded from aggregated catalog
			}
		}
		for _, t := range item.tools {
			t.Name = item.server + g.sep + t.Name
			aggregated = append(aggregated, t)
		}
	}

	resp, _ := protocol.NewResultResponse(req.ID, protocol.ToolsListResult{Tools: aggregated})
	return resp
}

func (g *VirtualGateway) handleToolsCall(ctx context.Context, sessionID, scopeID string, req *protocol.Message) *protocol.Message {
	start := time.Now()
	var params protocol.ToolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return protocol.NewErrorResponse(req.ID, protocol.ErrCodeInvalidParams, "invalid tools/call params", nil)
	}

	srvName, bareTool, ok := g.routeTool(params.Name)
	if !ok {
		return protocol.NewErrorResponse(req.ID, protocol.ErrCodeMethodNotFound, fmt.Sprintf("unknown namespaced tool %q", params.Name), nil)
	}
	backend := g.backends[srvName]

	if scopeID != "" && scopeID != policy.DefaultScope && g.engine.Taint != nil {
		cfg := g.engine.ConfigSnapshot()
		isolated := cfg != nil && cfg.IsScopeIsolated(scopeID)
		g.engine.Taint.EnsureScope(sessionID, scopeID, !isolated)
	}

	// Evaluate policy: prefer exact namespaced tool rule (`fs__read_file`), fall back to bare tool (`read_file`)
	policyToolName := params.Name
	if cfg := g.engine.ConfigSnapshot(); cfg != nil {
		if _, exists := cfg.Tools[params.Name]; !exists {
			if _, bareExists := cfg.Tools[bareTool]; bareExists {
				policyToolName = bareTool
			}
		}
	}
	dec := g.engine.Evaluate(sessionID, scopeID, policyToolName, params.Arguments)
	overheadMS := float64(time.Since(start).Microseconds()) / 1000.0
	spanID := fmt.Sprintf("sp_%d", g.spanSeq.Add(1))

	if dec.Action == policy.ActionDeny {
		g.recordSpan(spanID, srvName, params.Name, params.Arguments, string(dec.Taint), "DENY", dec.Rule, overheadMS, "blocked", nil)
		return protocol.NewErrorResponse(req.ID, protocol.ErrCodePolicyDenied,
			fmt.Sprintf("policy denied tool %q (%s): %s", params.Name, dec.Rule, dec.Reason), dec)
	}

	decisionLabel := "ALLOW"
	if dec.Action == policy.ActionHITL {
		if g.engine.Approver == nil {
			g.recordSpan(spanID, srvName, params.Name, params.Arguments, string(dec.Taint), "HITL_DENIED", dec.Rule, overheadMS, "blocked", nil)
			return protocol.NewErrorResponse(req.ID, protocol.ErrCodeHITLDenied,
				fmt.Sprintf("tool %q requires HITL approval but no approver configured", params.Name), dec)
		}
		appDec, err := g.engine.Approver.RequestApproval(ctx, policy.ApprovalRequest{
			ID:        fmt.Sprintf("hitl-%d", g.hitlSeq.Add(1)),
			SessionID: sessionID,
			Server:    srvName,
			Tool:      params.Name,
			Args:      params.Arguments,
			Taint:     dec.Taint,
			Rule:      dec.Rule,
			Reason:    dec.Reason,
			CreatedAt: time.Now().UTC(),
		})
		if err != nil || !appDec.Approved {
			g.recordSpan(spanID, srvName, params.Name, params.Arguments, string(dec.Taint), "HITL_DENIED", dec.Rule, overheadMS, "blocked", nil)
			code := protocol.ErrCodeHITLDenied
			if errors.Is(err, policy.ErrHITLTimeout) {
				code = protocol.ErrCodeHITLTimeout
			}
			return protocol.NewErrorResponse(req.ID, code, fmt.Sprintf("HITL denied tool %q", params.Name), dec)
		}
		decisionLabel = "HITL_APPROVED"
	}

	// Execute against target upstream backend
	upResp, err := backend.CallTool(ctx, bareTool, params.Arguments, params.Meta)
	if err != nil {
		g.recordSpan(spanID, srvName, params.Name, params.Arguments, string(dec.Taint), decisionLabel, dec.Rule, overheadMS, "upstream_error", nil)
		return protocol.NewErrorResponse(req.ID, protocol.ErrCodeInternalError, fmt.Sprintf("upstream %q error: %v", srvName, err), nil)
	}
	upResp.ID = append(json.RawMessage(nil), req.ID...)

	var redactedFields []string
	if upResp.Error == nil && len(upResp.Result) > 0 {
		resultText := string(upResp.Result)
		if g.broker != nil {
			if scrubbed, hits := g.broker.Redact(resultText); len(hits) > 0 {
				upResp.Result = json.RawMessage(scrubbed)
				resultText = scrubbed
				redactedFields = hits
			}
		}
		newTaint := g.engine.ObserveResponse(ctx, sessionID, scopeID, policyToolName, spanID, params.Arguments, resultText)
		dec.Taint = newTaint
	}

	status := "ok"
	if upResp.Error != nil {
		status = "error"
	}
	g.recordSpan(spanID, srvName, params.Name, params.Arguments, string(dec.Taint), decisionLabel, dec.Rule, overheadMS, status, redactedFields)
	return upResp
}

func (g *VirtualGateway) routeTool(namespaced string) (string, string, bool) {
	if idx := strings.Index(namespaced, g.sep); idx > 0 {
		srv := namespaced[:idx]
		tool := namespaced[idx+len(g.sep):]
		if _, ok := g.backends[srv]; ok && tool != "" {
			return srv, tool, true
		}
	}
	return "", "", false
}

func (g *VirtualGateway) recordSpan(spanID, server, tool string, args json.RawMessage, taint, decision, rule string, overheadMS float64, status string, redacted []string) {
	if g.recorder == nil {
		return
	}
	g.recorder.Record(trace.Record{
		TraceID:           g.traceID,
		SpanID:            spanID,
		Server:            server,
		Tool:              tool,
		Args:              args,
		SessionTaint:      taint,
		Decision:          decision,
		PolicyRule:        rule,
		GatewayOverheadMs: overheadMS,
		ResponseStatus:    status,
		RedactedFields:    redacted,
	})
}

func (g *VirtualGateway) createSession(headerScope string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := "gw-" + hex.EncodeToString(raw[:])
	now := time.Now()
	var expired []string
	g.sessMu.Lock()
	for id, s := range g.sessions {
		if now.Sub(s.lastSeen) > g.sessionTTL {
			delete(g.sessions, id)
			expired = append(expired, id)
		}
	}
	if len(g.sessions) >= g.maxSessions {
		var oldestID string
		var oldestTime time.Time
		for id, s := range g.sessions {
			if oldestID == "" || s.lastSeen.Before(oldestTime) {
				oldestID = id
				oldestTime = s.lastSeen
			}
		}
		if oldestID != "" {
			delete(g.sessions, oldestID)
			expired = append(expired, oldestID)
		}
	}
	sess := &gwSession{id: sid, lastSeen: now}
	if headerScope != "" {
		sess.boundScope = headerScope
		sess.scopeBound = true
	}
	g.sessions[sid] = sess
	g.sessMu.Unlock()

	for _, id := range expired {
		g.engine.ClearSession(id)
	}
	return sid, nil
}

func (g *VirtualGateway) lookupSession(sid, headerScope string) (string, error, error) {
	now := time.Now()
	g.sessMu.Lock()
	sess, ok := g.sessions[sid]
	if !ok {
		g.sessMu.Unlock()
		return "", fmt.Errorf("unknown or expired Mcp-Session-Id %q", sid), nil
	}
	if now.Sub(sess.lastSeen) > g.sessionTTL {
		delete(g.sessions, sid)
		g.sessMu.Unlock()
		g.engine.ClearSession(sid)
		return "", fmt.Errorf("session %q expired", sid), nil
	}
	sess.lastSeen = now
	if !sess.scopeBound {
		sess.boundScope = headerScope
		sess.scopeBound = true
	} else if headerScope != "" && headerScope != sess.boundScope {
		bound := sess.boundScope
		g.sessMu.Unlock()
		return "", nil, fmt.Errorf("session %q scope locked to %q; cannot switch to %q", sid, bound, headerScope)
	}
	bound := sess.boundScope
	g.sessMu.Unlock()
	return bound, nil, nil
}

func writeGWJSON(w http.ResponseWriter, status int, sessionID string, msg *protocol.Message) {
	b, err := protocol.EncodeMessage(msg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if sessionID != "" {
		w.Header().Set(protocol.HeaderMCPSessionID, sessionID)
	}
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// HTTPBackend connects VirtualGateway to an upstream Streamable HTTP MCP server.
type HTTPBackend struct {
	name           string
	url            string
	client         *http.Client
	headerInjector func(server string, h http.Header)
	mu             sync.Mutex
	sessionID      string
	reqSeq         atomic.Uint64
}

// NewHTTPBackend constructs an HTTPBackend for an upstream Streamable HTTP MCP server.
func NewHTTPBackend(name, targetURL string, headerInjector func(string, http.Header)) *HTTPBackend {
	return &HTTPBackend{
		name: name,
		url:  targetURL,
		client: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 128,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		headerInjector: headerInjector,
	}
}

func (b *HTTPBackend) Name() string { return b.name }
func (b *HTTPBackend) Close() error { return nil }

func (b *HTTPBackend) ensureInit(ctx context.Context) error {
	b.mu.Lock()
	if b.sessionID != "" {
		b.mu.Unlock()
		return nil
	}
	b.mu.Unlock()

	initMsg := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("1"),
		Method:  protocol.MethodInitialize,
		Params:  json.RawMessage(`{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"mcp-guard-gateway","version":"0.2.0"}}`),
	}
	_, sessID, err := b.doJSONRPC(ctx, initMsg, "")
	if err != nil {
		return err
	}
	b.mu.Lock()
	if sessID != "" {
		b.sessionID = sessID
	} else {
		b.sessionID = "__stateless__"
	}
	b.mu.Unlock()
	return nil
}

func (b *HTTPBackend) ListTools(ctx context.Context) ([]protocol.Tool, error) {
	if err := b.ensureInit(ctx); err != nil {
		return nil, err
	}
	req := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(fmt.Sprintf("%d", b.reqSeq.Add(1)+1)),
		Method:  protocol.MethodToolsList,
		Params:  json.RawMessage(`{}`),
	}
	resp, _, err := b.doJSONRPC(ctx, req, b.currentSess())
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	var res protocol.ToolsListResult
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		return nil, err
	}
	return res.Tools, nil
}

func (b *HTTPBackend) CallTool(ctx context.Context, toolName string, rawArgs, rawMeta json.RawMessage) (*protocol.Message, error) {
	if err := b.ensureInit(ctx); err != nil {
		return nil, err
	}
	paramsBytes, err := json.Marshal(protocol.ToolCallParams{
		Name:      toolName,
		Arguments: rawArgs,
		Meta:      rawMeta,
	})
	if err != nil {
		return nil, err
	}
	req := &protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(fmt.Sprintf("%d", b.reqSeq.Add(1)+1)),
		Method:  protocol.MethodToolsCall,
		Params:  paramsBytes,
	}
	resp, _, err := b.doJSONRPC(ctx, req, b.currentSess())
	return resp, err
}

func (b *HTTPBackend) currentSess() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sessionID == "__stateless__" {
		return ""
	}
	return b.sessionID
}

func (b *HTTPBackend) doJSONRPC(ctx context.Context, msg *protocol.Message, sessID string) (*protocol.Message, string, error) {
	payload, err := protocol.EncodeMessage(msg)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.url, bytes.NewReader(payload))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sessID != "" {
		req.Header.Set(protocol.HeaderMCPSessionID, sessID)
	}
	if b.headerInjector != nil {
		b.headerInjector(b.name, req.Header)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	retSess := strings.TrimSpace(resp.Header.Get(protocol.HeaderMCPSessionID))
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, retSess, err
	}
	if resp.StatusCode >= 400 {
		return nil, retSess, fmt.Errorf("upstream http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	dec, err := protocol.DecodeMessage(body)
	return dec, retSess, err
}

// StdioBackend manages a long-lived local stdio MCP subprocess behind VirtualGateway.
type StdioBackend struct {
	name    string
	mu      sync.Mutex
	cmd     *exec.Cmd
	inPipe  io.WriteCloser
	outRd   *bufio.Reader
	reqSeq  atomic.Uint64
	inited  bool
}

// NewStdioBackend starts a local stdio MCP server subprocess (optionally wrapped in Linux sandbox).
func NewStdioBackend(name, bin string, args, env []string, sbCfg sandbox.Config) (*StdioBackend, error) {
	wBin, wArgs, _, err := sandbox.WrapCommand(sbCfg, bin, args)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(wBin, wArgs...)
	if len(env) > 0 {
		cmd.Env = env
	}
	inPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &StdioBackend{
		name:   name,
		cmd:    cmd,
		inPipe: inPipe,
		outRd:  bufio.NewReaderSize(outPipe, 64*1024),
	}, nil
}

func (s *StdioBackend) Name() string { return s.name }

func (s *StdioBackend) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inPipe != nil {
		_ = s.inPipe.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_ = s.cmd.Wait()
	}
	return nil
}

func (s *StdioBackend) sendLocked(msg *protocol.Message) (*protocol.Message, error) {
	b, err := protocol.EncodeMessage(msg)
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if _, err := s.inPipe.Write(b); err != nil {
		return nil, err
	}
	idKey := msg.IDKey()
	for {
		line, err := s.outRd.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if resp, dErr := protocol.DecodeMessage(trimmed); dErr == nil && resp.IDKey() == idKey {
				return resp, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

func (s *StdioBackend) ensureInitLocked() error {
	if s.inited {
		return nil
	}
	_, err := s.sendLocked(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("1"),
		Method:  protocol.MethodInitialize,
		Params:  json.RawMessage(`{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"mcp-guard-gateway","version":"0.2.0"}}`),
	})
	if err != nil {
		return err
	}
	_, _ = s.inPipe.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"))
	s.inited = true
	return nil
}

func (s *StdioBackend) ListTools(_ context.Context) ([]protocol.Tool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureInitLocked(); err != nil {
		return nil, err
	}
	resp, err := s.sendLocked(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(fmt.Sprintf("%d", s.reqSeq.Add(1)+1)),
		Method:  protocol.MethodToolsList,
		Params:  json.RawMessage(`{}`),
	})
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	var res protocol.ToolsListResult
	if err := json.Unmarshal(resp.Result, &res); err != nil {
		return nil, err
	}
	return res.Tools, nil
}

func (s *StdioBackend) CallTool(_ context.Context, toolName string, rawArgs, rawMeta json.RawMessage) (*protocol.Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureInitLocked(); err != nil {
		return nil, err
	}
	paramsBytes, err := json.Marshal(protocol.ToolCallParams{
		Name:      toolName,
		Arguments: rawArgs,
		Meta:      rawMeta,
	})
	if err != nil {
		return nil, err
	}
	return s.sendLocked(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage(fmt.Sprintf("%d", s.reqSeq.Add(1)+1)),
		Method:  protocol.MethodToolsCall,
		Params:  paramsBytes,
	})
}
