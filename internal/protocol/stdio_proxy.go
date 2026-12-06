package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"sync"
	"time"
)

const methodNotificationsCancelled = "notifications/cancelled"

// StdioProxyConfig configures a transparent MCP stdio proxy wrapping a child process.
type StdioProxyConfig struct {
	ServerName  string
	Command     string
	Args        []string
	Env         []string
	WorkDir     string
	SessionID   string
	Scope       string
	Interceptor Interceptor
	Stderr      io.Writer
	Logger      *slog.Logger
}

type pendingRequest struct {
	msg       *Message
	method    string
	sentAt    time.Time
	reqOverh  time.Duration
	metadata  map[string]any
}

// StdioProxy wraps a local MCP server subprocess and intercepts newline-delimited JSON-RPC traffic.
type StdioProxy struct {
	cfg        StdioProxyConfig
	logger     *slog.Logger
	ic         Interceptor
	writeMu    sync.Mutex
	upWriteMu  sync.Mutex
	pendMu     sync.Mutex
	pending    map[string]pendingRequest
	inflightMu sync.Mutex
	inflight   map[string]context.CancelFunc
}

// NewStdioProxy constructs a new StdioProxy.
func NewStdioProxy(cfg StdioProxyConfig) (*StdioProxy, error) {
	if cfg.Command == "" {
		return nil, errors.New("stdio proxy requires a non-empty command")
	}
	if cfg.ServerName == "" {
		cfg.ServerName = cfg.Command
	}
	if cfg.SessionID == "" {
		cfg.SessionID = fmt.Sprintf("stdio-%d", time.Now().UnixNano())
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ic := cfg.Interceptor
	if ic == nil {
		ic = NoopInterceptor{}
	}
	return &StdioProxy{
		cfg:      cfg,
		logger:   logger,
		ic:       ic,
		pending:  make(map[string]pendingRequest),
		inflight: make(map[string]context.CancelFunc),
	}, nil
}

// Run starts the upstream subprocess and proxies JSON-RPC messages between clientIn/clientOut and the child.
func (p *StdioProxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(runCtx, p.cfg.Command, p.cfg.Args...)
	if p.cfg.WorkDir != "" {
		cmd.Dir = p.cfg.WorkDir
	}
	if len(p.cfg.Env) > 0 {
		cmd.Env = p.cfg.Env
	}
	if p.cfg.Stderr != nil {
		cmd.Stderr = p.cfg.Stderr
	}

	upIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("create upstream stdin pipe: %w", err)
	}
	upOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("create upstream stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start upstream mcp server %q: %w", p.cfg.Command, err)
	}

	errCh := make(chan error, 2)
	fatalErrCh := make(chan error, 1)
	signalFatal := func(err error) {
		if err == nil {
			return
		}
		select {
		case fatalErrCh <- err:
		default:
		}
		cancel()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Upstream
	go func() {
		defer wg.Done()
		defer func() { _ = upIn.Close() }()
		if err := p.pumpClientToUpstream(runCtx, clientIn, clientOut, upIn, signalFatal); err != nil && !errors.Is(err, io.EOF) {
			errCh <- fmt.Errorf("client->upstream: %w", err)
		}
	}()

	// Upstream -> Client
	go func() {
		defer wg.Done()
		if err := p.pumpUpstreamToClient(runCtx, upOut, clientOut, upIn); err != nil && !errors.Is(err, io.EOF) {
			errCh <- fmt.Errorf("upstream->client: %w", err)
		}
	}()

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	select {
	case fatalErr := <-fatalErrCh:
		_ = upIn.Close()
		_ = cmd.Wait()
		return fatalErr
	case <-doneCh:
	}

	waitErr := cmd.Wait()

	close(errCh)
	for pumpErr := range errCh {
		if pumpErr != nil && runCtx.Err() == nil {
			return pumpErr
		}
	}

	if ctx.Err() != nil {
		return nil
	}
	return waitErr
}

func (p *StdioProxy) pumpClientToUpstream(
	ctx context.Context,
	clientIn io.Reader,
	clientOut io.Writer,
	upIn io.Writer,
	signalFatal func(error),
) error {
	var reqWg sync.WaitGroup
	defer reqWg.Wait()

	reader := bufio.NewReaderSize(clientIn, 64*1024)
	for {
		line, err := readJSONLine(reader)
		if len(line) > 0 {
			msg, decErr := DecodeMessage(line)
			if decErr != nil {
				p.logger.Warn("invalid client json-rpc message", "error", decErr)
				errResp := NewErrorResponse(nil, ErrCodeParseError, decErr.Error(), nil)
				if wErr := p.writeClientMessage(clientOut, errResp); wErr != nil {
					return wErr
				}
			} else if msg.Method == methodNotificationsCancelled {
				p.cancelInflightFromNotification(msg)
				if handleErr := p.handleClientMessage(ctx, msg, clientOut, upIn); handleErr != nil {
					return handleErr
				}
			} else if msg.Method == MethodToolsCall && msg.IsRequest() {
				// Only tools/call runs in a goroutine (it may block waiting on HITL).
				// All other requests, notifications, and client responses run synchronously in arrival order.
				reqCtx, reqCancel := context.WithCancel(ctx)
				idKey := msg.IDKey()
				p.setInflight(idKey, reqCancel)
				reqWg.Add(1)
				go func(m *Message, c context.Context, cancelFn context.CancelFunc, k string) {
					defer reqWg.Done()
					defer cancelFn()
					defer p.deleteInflight(k)
					if hErr := p.handleClientMessage(c, m, clientOut, upIn); hErr != nil {
						signalFatal(fmt.Errorf("client->upstream(%s): %w", m.Method, hErr))
					}
				}(msg, reqCtx, reqCancel, idKey)
			} else {
				if handleErr := p.handleClientMessage(ctx, msg, clientOut, upIn); handleErr != nil {
					return handleErr
				}
			}
		}
		if err != nil {
			return err
		}
	}
}

func (p *StdioProxy) handleClientMessage(ctx context.Context, msg *Message, clientOut io.Writer, upIn io.Writer) error {
	start := time.Now()
	meta := make(map[string]any)
	if p.cfg.Scope != "" {
		meta["guard_scope"] = p.cfg.Scope
	}
	reqCtx := &RequestContext{
		SessionID:  p.cfg.SessionID,
		Server:     p.cfg.ServerName,
		Method:     msg.Method,
		Message:    msg.Clone(),
		ReceivedAt: start,
		Metadata:   meta,
	}

	blockResp, err := p.ic.OnRequest(ctx, reqCtx)
	if err != nil {
		if msg.IsRequest() {
			errResp := NewErrorResponse(msg.ID, ErrCodeInternalError, err.Error(), nil)
			return p.writeClientMessage(clientOut, errResp)
		}
		return nil
	}
	if blockResp != nil {
		if blockResp.ID == nil && msg.IsRequest() {
			blockResp.ID = append(jsonRawCopy(msg.ID), []byte{}...)
		}
		return p.writeClientMessage(clientOut, blockResp)
	}

	forwarded := reqCtx.Message
	if forwarded == nil {
		forwarded = msg
	}
	reqOverhead := time.Since(start)
	if v, ok := reqCtx.Metadata["req_overhead"].(time.Duration); ok {
		reqOverhead = v
	}

	if forwarded.IsRequest() {
		idKey := forwarded.IDKey()
		p.pendMu.Lock()
		p.pending[idKey] = pendingRequest{
			msg:      forwarded.Clone(),
			method:   forwarded.Method,
			sentAt:   time.Now(),
			reqOverh: reqOverhead,
			metadata: reqCtx.Metadata,
		}
		p.pendMu.Unlock()
	}

	encoded, err := EncodeMessage(forwarded)
	if err != nil {
		if forwarded.IsRequest() {
			p.deletePending(forwarded.IDKey())
			_ = p.writeClientMessage(clientOut, NewErrorResponse(msg.ID, ErrCodeInternalError, "encode forwarded message failed: "+err.Error(), nil))
		}
		return err
	}
	encoded = append(encoded, '\n')
	p.upWriteMu.Lock()
	_, wErr := upIn.Write(encoded)
	p.upWriteMu.Unlock()
	if wErr != nil {
		if forwarded.IsRequest() {
			p.deletePending(forwarded.IDKey())
			_ = p.writeClientMessage(clientOut, NewErrorResponse(msg.ID, ErrCodeInternalError, "upstream write failed: "+wErr.Error(), nil))
		}
		return wErr
	}
	return nil
}

func (p *StdioProxy) setInflight(idKey string, cancel context.CancelFunc) {
	if idKey == "" {
		return
	}
	p.inflightMu.Lock()
	p.inflight[idKey] = cancel
	p.inflightMu.Unlock()
}

func (p *StdioProxy) deleteInflight(idKey string) {
	if idKey == "" {
		return
	}
	p.inflightMu.Lock()
	delete(p.inflight, idKey)
	p.inflightMu.Unlock()
}

func (p *StdioProxy) cancelInflightFromNotification(msg *Message) {
	if msg == nil || len(msg.Params) == 0 {
		return
	}
	var payload struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if err := json.Unmarshal(msg.Params, &payload); err != nil || len(payload.RequestID) == 0 {
		return
	}
	idKey := (&Message{ID: payload.RequestID}).IDKey()
	if idKey == "" {
		return
	}
	p.inflightMu.Lock()
	cancelFn, ok := p.inflight[idKey]
	p.inflightMu.Unlock()
	if ok && cancelFn != nil {
		cancelFn()
	}
	p.deletePending(idKey)
}

func (p *StdioProxy) pumpUpstreamToClient(ctx context.Context, upOut io.Reader, clientOut io.Writer, upIn io.Writer) error {
	reader := bufio.NewReaderSize(upOut, 64*1024)
	for {
		line, err := readJSONLine(reader)
		if len(line) > 0 {
			if handleErr := p.handleUpstreamLine(ctx, line, clientOut, upIn); handleErr != nil {
				return handleErr
			}
		}
		if err != nil {
			return err
		}
	}
}

func (p *StdioProxy) handleUpstreamLine(ctx context.Context, line []byte, clientOut io.Writer, upIn io.Writer) error {
	msg, err := DecodeMessage(line)
	if err != nil {
		p.logger.Warn("invalid upstream json-rpc message, forwarding raw", "error", err)
		return p.writeClientRawLine(clientOut, line)
	}

	// Server-initiated requests (such as sampling/createMessage) are intercepted before reaching the client.
	if msg.Method != "" && !msg.IsResponse() {
		if msg.Method == MethodSamplingCreate {
			meta := map[string]any{"direction": "server_to_client"}
			if p.cfg.Scope != "" {
				meta["guard_scope"] = p.cfg.Scope
			}
			reqCtx := &RequestContext{
				SessionID:  p.cfg.SessionID,
				Server:     p.cfg.ServerName,
				Method:     msg.Method,
				Message:    msg.Clone(),
				ReceivedAt: time.Now(),
				Metadata:   meta,
			}
			blockResp, icErr := p.ic.OnRequest(ctx, reqCtx)
			if icErr != nil {
				blockResp = NewErrorResponse(msg.ID, ErrCodeInternalError, icErr.Error(), nil)
			}
			if blockResp != nil {
				if msg.IsRequest() {
					if blockResp.ID == nil {
						blockResp.ID = jsonRawCopy(msg.ID)
					}
					if enc, encErr := EncodeMessage(blockResp); encErr == nil {
						enc = append(enc, '\n')
						p.upWriteMu.Lock()
						_, _ = upIn.Write(enc)
						p.upWriteMu.Unlock()
					}
				}
				return nil
			}
		}
		return p.writeClientMessage(clientOut, msg)
	}

	idKey := msg.IDKey()
	pend, hasPend := p.popPending(idKey)

	respCtx := &ResponseContext{
		SessionID:  p.cfg.SessionID,
		Server:     p.cfg.ServerName,
		Response:   msg.Clone(),
		ReceivedAt: time.Now(),
	}
	if hasPend {
		respCtx.Method = pend.method
		respCtx.Request = pend.msg
		respCtx.UpstreamDuration = time.Since(pend.sentAt)
		respCtx.GatewayOverhead = pend.reqOverh
		respCtx.Metadata = pend.metadata
	} else {
		respCtx.Metadata = make(map[string]any)
	}

	start := time.Now()
	override, icErr := p.ic.OnResponse(ctx, respCtx)
	respCtx.GatewayOverhead += time.Since(start)

	if icErr != nil {
		errResp := NewErrorResponse(msg.ID, ErrCodeInternalError, icErr.Error(), nil)
		return p.writeClientMessage(clientOut, errResp)
	}
	out := respCtx.Response
	if override != nil {
		out = override
	}
	if out == nil {
		out = msg
	}
	return p.writeClientMessage(clientOut, out)
}

func (p *StdioProxy) popPending(idKey string) (pendingRequest, bool) {
	if idKey == "" {
		return pendingRequest{}, false
	}
	p.pendMu.Lock()
	defer p.pendMu.Unlock()
	req, ok := p.pending[idKey]
	if ok {
		delete(p.pending, idKey)
	}
	return req, ok
}

func (p *StdioProxy) deletePending(idKey string) {
	if idKey == "" {
		return
	}
	p.pendMu.Lock()
	delete(p.pending, idKey)
	p.pendMu.Unlock()
}

func (p *StdioProxy) writeClientMessage(w io.Writer, msg *Message) error {
	encoded, err := EncodeMessage(msg)
	if err != nil {
		return err
	}
	return p.writeClientRawLine(w, encoded)
}

func (p *StdioProxy) writeClientRawLine(w io.Writer, line []byte) error {
	out := make([]byte, len(line)+1)
	copy(out, line)
	out[len(line)] = '\n'
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_, err := w.Write(out)
	return err
}

func readJSONLine(r *bufio.Reader) ([]byte, error) {
	for {
		line, err := r.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			return trimmed, err
		}
		if err != nil {
			return nil, err
		}
	}
}

func jsonRawCopy(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	cp := make([]byte, len(src))
	copy(cp, src)
	return cp
}
