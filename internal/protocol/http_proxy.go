package protocol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	HeaderMCPSessionID  = "Mcp-Session-Id"
	HeaderMCPGuardScope = "Mcp-Guard-Scope"
)

// HTTPProxyConfig configures an MCP Streamable HTTP and SSE transparent proxy.
type HTTPProxyConfig struct {
	ServerName     string
	UpstreamURL    string
	ListenAddr     string
	Interceptor    Interceptor
	HeaderInjector func(server string, h http.Header)
	Client         *http.Client
	Logger         *slog.Logger
}

// HTTPProxy intercepts MCP Streamable HTTP (POST JSON / SSE) and SSE (GET) traffic.
type HTTPProxy struct {
	cfg            HTTPProxyConfig
	upstream       *url.URL
	client         *http.Client
	ic             Interceptor
	logger         *slog.Logger
	sessionSeq     atomic.Uint64
	sessMu         sync.RWMutex
	clientSessions map[string]string
	sessionScopes  map[string]string
}

// NewHTTPProxy creates an HTTPProxy targeting cfg.UpstreamURL.
func NewHTTPProxy(cfg HTTPProxyConfig) (*HTTPProxy, error) {
	if cfg.UpstreamURL == "" {
		return nil, errors.New("http proxy requires non-empty UpstreamURL")
	}
	u, err := url.Parse(cfg.UpstreamURL)
	if err != nil {
		return nil, fmt.Errorf("parse UpstreamURL %q: %w", cfg.UpstreamURL, err)
	}
	if cfg.ServerName == "" {
		cfg.ServerName = u.Host
	}
	client := cfg.Client
	if client == nil {
		transport := &http.Transport{
			MaxIdleConns:        512,
			MaxIdleConnsPerHost: 512,
			IdleConnTimeout:     90 * time.Second,
			DisableCompression:  true,
		}
		client = &http.Client{
			Timeout:   0, // Do not time out long-lived SSE streams
			Transport: transport,
		}
	}
	ic := cfg.Interceptor
	if ic == nil {
		ic = NoopInterceptor{}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &HTTPProxy{
		cfg:            cfg,
		upstream:       u,
		client:         client,
		ic:             ic,
		logger:         logger,
		clientSessions: make(map[string]string),
		sessionScopes:  make(map[string]string),
	}, nil
}

// ListenAndServe runs the HTTP proxy on cfg.ListenAddr until ctx is cancelled.
func (p *HTTPProxy) ListenAndServe(ctx context.Context) error {
	addr := p.cfg.ListenAddr
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           p,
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

// ServeHTTP handles MCP Streamable HTTP POST, GET (SSE), and DELETE requests.
func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		p.handlePost(w, r)
	case http.MethodGet, http.MethodDelete:
		p.handlePassthrough(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *HTTPProxy) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	defer func() { _ = r.Body.Close() }()

	msg, err := DecodeMessage(body)
	if err != nil {
		writeJSONResponse(w, http.StatusOK, "", NewErrorResponse(nil, ErrCodeParseError, err.Error(), nil))
		return
	}

	sessionID := p.resolveSessionID(r)

	boundScope, scopeErr := p.bindOrVerifySessionScope(sessionID, msg.Method, strings.TrimSpace(r.Header.Get(HeaderMCPGuardScope)))
	if scopeErr != nil {
		writeJSONResponse(w, http.StatusForbidden, sessionID, NewErrorResponse(msg.ID, ErrCodePolicyDenied, scopeErr.Error(), map[string]any{
			"rule": "scope_change_rejected",
		}))
		return
	}

	meta := map[string]any{}
	if boundScope != "" {
		meta["guard_scope"] = boundScope
	}

	start := time.Now()
	reqCtx := &RequestContext{
		SessionID:  sessionID,
		Server:     p.cfg.ServerName,
		Method:     msg.Method,
		Message:    msg.Clone(),
		ReceivedAt: start,
		Metadata:   meta,
	}

	blockResp, icErr := p.ic.OnRequest(r.Context(), reqCtx)
	if icErr != nil {
		writeJSONResponse(w, http.StatusOK, sessionID, NewErrorResponse(msg.ID, ErrCodeInternalError, icErr.Error(), nil))
		return
	}
	if blockResp != nil {
		if blockResp.ID == nil && msg.IsRequest() {
			blockResp.ID = jsonRawCopy(msg.ID)
		}
		writeJSONResponse(w, http.StatusOK, sessionID, blockResp)
		return
	}

	forwarded := reqCtx.Message
	if forwarded == nil {
		forwarded = msg
	}
	reqOverhead := time.Since(start)
	if v, ok := reqCtx.Metadata["req_overhead"].(time.Duration); ok {
		reqOverhead = v
	}

	forwardBody, err := EncodeMessage(forwarded)
	if err != nil {
		writeJSONResponse(w, http.StatusOK, sessionID, NewErrorResponse(msg.ID, ErrCodeInternalError, err.Error(), nil))
		return
	}

	targetURL := p.resolveTargetURL(r)
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, bytes.NewReader(forwardBody))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyRequestHeaders(r.Header, upReq.Header)
	if upReq.Header.Get("Content-Type") == "" {
		upReq.Header.Set("Content-Type", "application/json")
	}
	if p.cfg.HeaderInjector != nil {
		p.cfg.HeaderInjector(p.cfg.ServerName, upReq.Header)
	}

	upStart := time.Now()
	upResp, err := p.client.Do(upReq)
	if err != nil {
		writeJSONResponse(w, http.StatusBadGateway, sessionID, NewErrorResponse(msg.ID, ErrCodeInternalError, "upstream request failed: "+err.Error(), nil))
		return
	}
	defer func() { _ = upResp.Body.Close() }()
	upstreamDuration := time.Since(upStart)

	if upSess := upResp.Header.Get(HeaderMCPSessionID); upSess != "" {
		sessionID = upSess
		p.rememberClientSession(r, upSess)
	}

	ct := strings.ToLower(upResp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		p.handleSSEResponse(w, r.Context(), upResp, sessionID, forwarded, reqOverhead, upstreamDuration, reqCtx.Metadata)
		return
	}

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, 32*1024*1024))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}

	if len(bytes.TrimSpace(respBytes)) == 0 {
		copyResponseHeaders(upResp.Header, w.Header())
		w.WriteHeader(upResp.StatusCode)
		return
	}

	respMsg, decErr := DecodeMessage(respBytes)
	if decErr != nil {
		copyResponseHeaders(upResp.Header, w.Header())
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(respBytes)
		return
	}

	finalMsg := p.runResponseInterceptor(r.Context(), sessionID, forwarded, respMsg, upstreamDuration, reqOverhead, reqCtx.Metadata)
	outBytes, err := EncodeMessage(finalMsg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	copyResponseHeaders(upResp.Header, w.Header())
	w.Header().Set("Content-Type", "application/json")
	if sessionID != "" {
		w.Header().Set(HeaderMCPSessionID, sessionID)
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(outBytes)
}

func (p *HTTPProxy) handleSSEResponse(
	w http.ResponseWriter,
	ctx context.Context,
	upResp *http.Response,
	sessionID string,
	reqMsg *Message,
	reqOverhead time.Duration,
	upstreamDuration time.Duration,
	reqMetadata map[string]any,
) {
	copyResponseHeaders(upResp.Header, w.Header())
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	if sessionID != "" {
		w.Header().Set(HeaderMCPSessionID, sessionID)
	}
	w.WriteHeader(upResp.StatusCode)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	reader := bufio.NewReaderSize(upResp.Body, 64*1024)
	var eventLines []string
	var dataLines []string

	flushEvent := func() {
		if len(eventLines) == 0 && len(dataLines) == 0 {
			return
		}
		for _, l := range eventLines {
			_, _ = io.WriteString(w, l+"\n")
		}
		if len(dataLines) > 0 {
			joined := strings.Join(dataLines, "\n")
			if msg, err := DecodeMessage([]byte(joined)); err == nil && (msg.IsResponse() || msg.Method == "") {
				finalMsg := p.runResponseInterceptor(ctx, sessionID, reqMsg, msg, upstreamDuration, reqOverhead, reqMetadata)
				if enc, encErr := EncodeMessage(finalMsg); encErr == nil {
					_, _ = io.WriteString(w, "data: "+string(enc)+"\n")
				} else {
					for _, dl := range dataLines {
						_, _ = io.WriteString(w, "data: "+dl+"\n")
					}
				}
			} else {
				for _, dl := range dataLines {
					_, _ = io.WriteString(w, "data: "+dl+"\n")
				}
			}
		}
		_, _ = io.WriteString(w, "\n")
		if flusher != nil {
			flusher.Flush()
		}
		eventLines = eventLines[:0]
		dataLines = dataLines[:0]
	}

	for {
		rawLine, err := reader.ReadBytes('\n')
		if len(rawLine) > 0 {
			line := strings.TrimRight(string(rawLine), "\r\n")
			switch {
			case line == "":
				flushEvent()
			case strings.HasPrefix(line, "data:"):
				val := strings.TrimPrefix(line, "data:")
				val = strings.TrimPrefix(val, " ")
				dataLines = append(dataLines, val)
			case strings.HasPrefix(line, ":"):
				// SSE comment / keepalive
				_, _ = io.WriteString(w, line+"\n")
				if flusher != nil {
					flusher.Flush()
				}
			default:
				eventLines = append(eventLines, line)
			}
		}
		if err != nil {
			flushEvent()
			return
		}
	}
}

func (p *HTTPProxy) handlePassthrough(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		p.clearClientSession(r)
	}
	targetURL := p.resolveTargetURL(r)
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyRequestHeaders(r.Header, upReq.Header)
	if p.cfg.HeaderInjector != nil {
		p.cfg.HeaderInjector(p.cfg.ServerName, upReq.Header)
	}

	upResp, err := p.client.Do(upReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = upResp.Body.Close() }()

	copyResponseHeaders(upResp.Header, w.Header())
	w.WriteHeader(upResp.StatusCode)

	flusher, canFlush := w.(http.Flusher)
	if strings.Contains(strings.ToLower(upResp.Header.Get("Content-Type")), "text/event-stream") && canFlush {
		reader := bufio.NewReaderSize(upResp.Body, 16*1024)
		for {
			line, readErr := reader.ReadBytes('\n')
			if len(line) > 0 {
				_, _ = w.Write(line)
				flusher.Flush()
			}
			if readErr != nil {
				return
			}
		}
	}
	_, _ = io.Copy(w, upResp.Body)
}

func (p *HTTPProxy) runResponseInterceptor(
	ctx context.Context,
	sessionID string,
	reqMsg *Message,
	respMsg *Message,
	upstreamDuration time.Duration,
	reqOverhead time.Duration,
	reqMetadata map[string]any,
) *Message {
	meta := make(map[string]any, len(reqMetadata))
	for k, v := range reqMetadata {
		meta[k] = v
	}
	respCtx := &ResponseContext{
		SessionID:        sessionID,
		Server:           p.cfg.ServerName,
		Method:           reqMsg.Method,
		Request:          reqMsg,
		Response:         respMsg.Clone(),
		UpstreamDuration: upstreamDuration,
		ReceivedAt:       time.Now(),
		GatewayOverhead:  reqOverhead,
		Metadata:         meta,
	}
	start := time.Now()
	override, err := p.ic.OnResponse(ctx, respCtx)
	respCtx.GatewayOverhead += time.Since(start)
	if err != nil {
		return NewErrorResponse(respMsg.ID, ErrCodeInternalError, err.Error(), nil)
	}
	if override != nil {
		return override
	}
	if respCtx.Response != nil {
		return respCtx.Response
	}
	return respMsg
}

func (p *HTTPProxy) resolveTargetURL(r *http.Request) string {
	u := *p.upstream
	if r.URL.RawQuery != "" {
		if u.RawQuery == "" {
			u.RawQuery = r.URL.RawQuery
		} else {
			u.RawQuery = u.RawQuery + "&" + r.URL.RawQuery
		}
	}
	return u.String()
}

func copyRequestHeaders(src, dst http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" || lk == "connection" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(src, dst http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "connection" || lk == "transfer-encoding" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func (p *HTTPProxy) resolveSessionID(r *http.Request) string {
	if sid := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID)); sid != "" {
		return sid
	}
	key := clientFingerprint(r)
	p.sessMu.RLock()
	if existing, ok := p.clientSessions[key]; ok && existing != "" {
		p.sessMu.RUnlock()
		return existing
	}
	p.sessMu.RUnlock()

	p.sessMu.Lock()
	defer p.sessMu.Unlock()
	if existing, ok := p.clientSessions[key]; ok && existing != "" {
		return existing
	}
	seq := p.sessionSeq.Add(1)
	sid := fmt.Sprintf("gw-sess-%d", seq)
	p.clientSessions[key] = sid
	return sid
}

func (p *HTTPProxy) bindOrVerifySessionScope(sessionID, method, headerScope string) (string, error) {
	p.sessMu.Lock()
	defer p.sessMu.Unlock()

	existing, bound := p.sessionScopes[sessionID]
	if !bound {
		if headerScope != "" {
			p.sessionScopes[sessionID] = headerScope
			return headerScope, nil
		}
		// Bind root scope on first non-initialize call so a later header cannot escape taint.
		if method != MethodInitialize {
			p.sessionScopes[sessionID] = ""
		}
		return "", nil
	}

	// Once a scope is bound to the session, reject any attempt to change it.
	if headerScope != "" && headerScope != existing {
		return "", fmt.Errorf("session %q scope is locked to %q; cannot switch to %q", sessionID, scopeLabel(existing), headerScope)
	}
	return existing, nil
}

func scopeLabel(s string) string {
	if s == "" {
		return "root"
	}
	return s
}

func (p *HTTPProxy) rememberClientSession(r *http.Request, sessionID string) {
	if sessionID == "" {
		return
	}
	key := clientFingerprint(r)
	p.sessMu.Lock()
	if prev, ok := p.clientSessions[key]; ok && prev != sessionID {
		if sc, bound := p.sessionScopes[prev]; bound {
			p.sessionScopes[sessionID] = sc
			delete(p.sessionScopes, prev)
		}
	}
	p.clientSessions[key] = sessionID
	p.sessMu.Unlock()
}

func (p *HTTPProxy) clearClientSession(r *http.Request) {
	key := clientFingerprint(r)
	p.sessMu.Lock()
	if prev, ok := p.clientSessions[key]; ok {
		delete(p.sessionScopes, prev)
	}
	delete(p.clientSessions, key)
	p.sessMu.Unlock()
}

func clientFingerprint(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host + "|" + r.UserAgent()
}

func writeJSONResponse(w http.ResponseWriter, status int, sessionID string, msg *Message) {
	b, err := EncodeMessage(msg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if sessionID != "" {
		w.Header().Set(HeaderMCPSessionID, sessionID)
	}
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
