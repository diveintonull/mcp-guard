package protocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	HeaderMCPSessionID  = "Mcp-Session-Id"
	HeaderMCPGuardScope = "Mcp-Guard-Scope"

	defaultHTTPSessionTTL = 30 * time.Minute
	defaultHTTPMaxSession = 4096
)

// HTTPProxyConfig configures an MCP Streamable HTTP and SSE transparent proxy.
type HTTPProxyConfig struct {
	ServerName      string
	UpstreamURL     string
	ListenAddr      string
	Interceptor     Interceptor
	HeaderInjector  func(server string, h http.Header)
	Client          *http.Client
	Logger          *slog.Logger
	SessionTTL      time.Duration
	MaxSessions     int
	OnSessionExpire func(sessionID string)
	Now             func() time.Time
}

type httpSession struct {
	gatewayID  string
	upstreamID string
	boundScope string
	scopeBound bool
	createdAt  time.Time
	lastSeen   time.Time
}

// HTTPProxy intercepts MCP Streamable HTTP (POST JSON / SSE) and SSE (GET) traffic.
type HTTPProxy struct {
	cfg         HTTPProxyConfig
	upstream    *url.URL
	client      *http.Client
	ic          Interceptor
	logger      *slog.Logger
	sessionTTL  time.Duration
	maxSessions int
	nowFn       func() time.Time
	sessMu      sync.Mutex
	sessions    map[string]*httpSession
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
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = defaultHTTPSessionTTL
	}
	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = defaultHTTPMaxSession
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &HTTPProxy{
		cfg:         cfg,
		upstream:    u,
		client:      client,
		ic:          ic,
		logger:      logger,
		sessionTTL:  ttl,
		maxSessions: maxSess,
		nowFn:       nowFn,
		sessions:    make(map[string]*httpSession),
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

	msgs, isBatch, err := DecodeBatchOrSingle(body)
	if err != nil {
		writeJSONResponse(w, http.StatusOK, "", NewErrorResponse(nil, ErrCodeParseError, err.Error(), nil))
		return
	}
	if isBatch {
		p.handleBatchPost(w, r, msgs)
		return
	}
	msg := msgs[0]

	headerScope := strings.TrimSpace(r.Header.Get(HeaderMCPGuardScope))
	var (
		sessionID  string
		upstreamID string
		boundScope string
	)
	if msg.Method == MethodInitialize {
		var genErr error
		sessionID, boundScope, genErr = p.createSession(headerScope)
		if genErr != nil {
			writeJSONResponse(w, http.StatusInternalServerError, "", NewErrorResponse(msg.ID, ErrCodeInternalError, genErr.Error(), nil))
			return
		}
	} else {
		reqSessID := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
		if reqSessID == "" {
			writeJSONResponse(w, http.StatusBadRequest, "", NewErrorResponse(msg.ID, ErrCodeInvalidRequest, "missing Mcp-Session-Id header; initialize session first", nil))
			return
		}
		var lookupErr error
		var scopeErr error
		upstreamID, boundScope, lookupErr, scopeErr = p.lookupAndTouchSession(reqSessID, headerScope)
		if lookupErr != nil {
			writeJSONResponse(w, http.StatusBadRequest, "", NewErrorResponse(msg.ID, ErrCodeInvalidRequest, lookupErr.Error(), nil))
			return
		}
		if scopeErr != nil {
			writeJSONResponse(w, http.StatusForbidden, reqSessID, NewErrorResponse(msg.ID, ErrCodePolicyDenied, scopeErr.Error(), map[string]any{
				"rule": "scope_change_rejected",
			}))
			return
		}
		sessionID = reqSessID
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
	if upstreamID != "" {
		upReq.Header.Set(HeaderMCPSessionID, upstreamID)
	} else {
		upReq.Header.Del(HeaderMCPSessionID)
	}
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

	if upSess := strings.TrimSpace(upResp.Header.Get(HeaderMCPSessionID)); upSess != "" {
		p.setUpstreamSessionID(sessionID, upSess)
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

func (p *HTTPProxy) handleBatchPost(w http.ResponseWriter, r *http.Request, msgs []*Message) {
	headerScope := strings.TrimSpace(r.Header.Get(HeaderMCPGuardScope))
	reqSessID := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
	var (
		sessionID  string
		upstreamID string
		boundScope string
	)

	hasInit := false
	for _, m := range msgs {
		if m.Method == MethodInitialize {
			hasInit = true
			break
		}
	}
	if hasInit && reqSessID == "" {
		var genErr error
		sessionID, boundScope, genErr = p.createSession(headerScope)
		if genErr != nil {
			writeJSONResponse(w, http.StatusInternalServerError, "", NewErrorResponse(nil, ErrCodeInternalError, genErr.Error(), nil))
			return
		}
	} else {
		if reqSessID == "" {
			writeJSONResponse(w, http.StatusBadRequest, "", NewErrorResponse(nil, ErrCodeInvalidRequest, "missing Mcp-Session-Id header; initialize session first", nil))
			return
		}
		var lookupErr, scopeErr error
		upstreamID, boundScope, lookupErr, scopeErr = p.lookupAndTouchSession(reqSessID, headerScope)
		if lookupErr != nil {
			writeJSONResponse(w, http.StatusBadRequest, "", NewErrorResponse(nil, ErrCodeInvalidRequest, lookupErr.Error(), nil))
			return
		}
		if scopeErr != nil {
			writeJSONResponse(w, http.StatusForbidden, reqSessID, NewErrorResponse(nil, ErrCodePolicyDenied, scopeErr.Error(), map[string]any{
				"rule": "scope_change_rejected",
			}))
			return
		}
		sessionID = reqSessID
	}

	responses := make([]*Message, 0, len(msgs))
	for _, msg := range msgs {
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
			if msg.IsRequest() {
				responses = append(responses, NewErrorResponse(msg.ID, ErrCodeInternalError, icErr.Error(), nil))
			}
			continue
		}
		if blockResp != nil {
			if msg.IsRequest() {
				if blockResp.ID == nil {
					blockResp.ID = jsonRawCopy(msg.ID)
				}
				responses = append(responses, blockResp)
			}
			continue
		}

		forwarded := reqCtx.Message
		if forwarded == nil {
			forwarded = msg
		}
		reqOverhead := time.Since(start)
		forwardBody, encErr := EncodeMessage(forwarded)
		if encErr != nil {
			if msg.IsRequest() {
				responses = append(responses, NewErrorResponse(msg.ID, ErrCodeInternalError, encErr.Error(), nil))
			}
			continue
		}

		targetURL := p.resolveTargetURL(r)
		upReq, reqErr := http.NewRequestWithContext(r.Context(), http.MethodPost, targetURL, bytes.NewReader(forwardBody))
		if reqErr != nil {
			if msg.IsRequest() {
				responses = append(responses, NewErrorResponse(msg.ID, ErrCodeInternalError, reqErr.Error(), nil))
			}
			continue
		}
		copyRequestHeaders(r.Header, upReq.Header)
		if upstreamID != "" {
			upReq.Header.Set(HeaderMCPSessionID, upstreamID)
		} else {
			upReq.Header.Del(HeaderMCPSessionID)
		}
		if upReq.Header.Get("Content-Type") == "" {
			upReq.Header.Set("Content-Type", "application/json")
		}
		if p.cfg.HeaderInjector != nil {
			p.cfg.HeaderInjector(p.cfg.ServerName, upReq.Header)
		}

		upStart := time.Now()
		upResp, doErr := p.client.Do(upReq)
		if doErr != nil {
			if msg.IsRequest() {
				responses = append(responses, NewErrorResponse(msg.ID, ErrCodeInternalError, "upstream request failed: "+doErr.Error(), nil))
			}
			continue
		}
		upstreamDuration := time.Since(upStart)
		if upSess := strings.TrimSpace(upResp.Header.Get(HeaderMCPSessionID)); upSess != "" {
			upstreamID = upSess
			p.setUpstreamSessionID(sessionID, upSess)
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(upResp.Body, 32*1024*1024))
		_ = upResp.Body.Close()
		if readErr != nil || len(bytes.TrimSpace(respBytes)) == 0 {
			continue
		}
		respMsg, decErr := DecodeMessage(respBytes)
		if decErr != nil {
			continue
		}
		finalMsg := p.runResponseInterceptor(r.Context(), sessionID, forwarded, respMsg, upstreamDuration, reqOverhead, reqCtx.Metadata)
		if msg.IsRequest() {
			responses = append(responses, finalMsg)
		}
	}

	if len(responses) == 0 {
		if sessionID != "" {
			w.Header().Set(HeaderMCPSessionID, sessionID)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	outBytes, err := EncodeBatch(responses)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if sessionID != "" {
		w.Header().Set(HeaderMCPSessionID, sessionID)
	}
	w.WriteHeader(http.StatusOK)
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
	reqSessID := strings.TrimSpace(r.Header.Get(HeaderMCPSessionID))
	var upstreamID string
	if r.Method == http.MethodDelete {
		if reqSessID == "" {
			http.Error(w, "missing Mcp-Session-Id header", http.StatusBadRequest)
			return
		}
		var ok bool
		upstreamID, ok = p.deleteSession(reqSessID)
		if !ok {
			http.Error(w, "unknown or expired Mcp-Session-Id", http.StatusBadRequest)
			return
		}
	} else if reqSessID != "" {
		var lookupErr error
		upstreamID, _, lookupErr, _ = p.lookupAndTouchSession(reqSessID, "")
		if lookupErr != nil {
			http.Error(w, lookupErr.Error(), http.StatusBadRequest)
			return
		}
	}

	targetURL := p.resolveTargetURL(r)
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyRequestHeaders(r.Header, upReq.Header)
	if upstreamID != "" {
		upReq.Header.Set(HeaderMCPSessionID, upstreamID)
	} else {
		upReq.Header.Del(HeaderMCPSessionID)
	}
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

func (p *HTTPProxy) createSession(headerScope string) (string, string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("generate session id: %w", err)
	}
	gwID := "gw-" + hex.EncodeToString(raw[:])
	now := p.nowFn()

	var expired []string
	p.sessMu.Lock()
	expired = p.evictExpiredLocked(now)
	if len(p.sessions) >= p.maxSessions {
		if evicted := p.evictOldestLocked(); evicted != "" {
			expired = append(expired, evicted)
		}
	}
	sess := &httpSession{
		gatewayID: gwID,
		createdAt: now,
		lastSeen:  now,
	}
	if headerScope != "" {
		sess.boundScope = headerScope
		sess.scopeBound = true
	}
	p.sessions[gwID] = sess
	p.sessMu.Unlock()

	p.notifyExpired(expired)
	return gwID, sess.boundScope, nil
}

func (p *HTTPProxy) lookupAndTouchSession(gwID, headerScope string) (upstreamID string, boundScope string, lookupErr error, scopeErr error) {
	now := p.nowFn()
	var expired []string

	p.sessMu.Lock()
	sess, ok := p.sessions[gwID]
	if !ok {
		p.sessMu.Unlock()
		return "", "", fmt.Errorf("unknown or expired Mcp-Session-Id %q", gwID), nil
	}
	if now.Sub(sess.lastSeen) > p.sessionTTL {
		delete(p.sessions, gwID)
		expired = append(expired, gwID)
		p.sessMu.Unlock()
		p.notifyExpired(expired)
		return "", "", fmt.Errorf("session %q expired; re-initialize", gwID), nil
	}
	sess.lastSeen = now
	if !sess.scopeBound {
		sess.boundScope = headerScope
		sess.scopeBound = true
	} else if headerScope != "" && headerScope != sess.boundScope {
		bound := sess.boundScope
		p.sessMu.Unlock()
		return "", "", nil, fmt.Errorf("session %q scope is locked to %q; cannot switch to %q", gwID, scopeLabel(bound), headerScope)
	}
	upstreamID = sess.upstreamID
	boundScope = sess.boundScope
	p.sessMu.Unlock()
	return upstreamID, boundScope, nil, nil
}

func (p *HTTPProxy) setUpstreamSessionID(gwID, upstreamID string) {
	if gwID == "" || upstreamID == "" {
		return
	}
	p.sessMu.Lock()
	if sess, ok := p.sessions[gwID]; ok {
		sess.upstreamID = upstreamID
	}
	p.sessMu.Unlock()
}

func (p *HTTPProxy) deleteSession(gwID string) (string, bool) {
	p.sessMu.Lock()
	sess, ok := p.sessions[gwID]
	if !ok {
		p.sessMu.Unlock()
		return "", false
	}
	upstreamID := sess.upstreamID
	delete(p.sessions, gwID)
	p.sessMu.Unlock()

	p.notifyExpired([]string{gwID})
	return upstreamID, true
}

func (p *HTTPProxy) evictExpiredLocked(now time.Time) []string {
	var expired []string
	for id, sess := range p.sessions {
		if now.Sub(sess.lastSeen) > p.sessionTTL {
			delete(p.sessions, id)
			expired = append(expired, id)
		}
	}
	return expired
}

func (p *HTTPProxy) evictOldestLocked() string {
	var oldestID string
	var oldestTime time.Time
	for id, sess := range p.sessions {
		if oldestID == "" || sess.lastSeen.Before(oldestTime) {
			oldestID = id
			oldestTime = sess.lastSeen
		}
	}
	if oldestID != "" {
		delete(p.sessions, oldestID)
	}
	return oldestID
}

func (p *HTTPProxy) notifyExpired(ids []string) {
	if p.cfg.OnSessionExpire == nil {
		return
	}
	for _, id := range ids {
		p.cfg.OnSessionExpire(id)
	}
}

func scopeLabel(s string) string {
	if s == "" {
		return "root"
	}
	return s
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
