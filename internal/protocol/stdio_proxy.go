package protocol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"sync"
	"time"
)

// StdioProxyConfig configures a transparent MCP stdio proxy wrapping a child process.
type StdioProxyConfig struct {
	ServerName  string
	Command     string
	Args        []string
	Env         []string
	WorkDir     string
	SessionID   string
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
	cfg     StdioProxyConfig
	logger  *slog.Logger
	ic      Interceptor
	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending map[string]pendingRequest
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
		cfg:     cfg,
		logger:  logger,
		ic:      ic,
		pending: make(map[string]pendingRequest),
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
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Upstream
	go func() {
		defer wg.Done()
		defer func() { _ = upIn.Close() }()
		if err := p.pumpClientToUpstream(runCtx, clientIn, clientOut, upIn); err != nil && !errors.Is(err, io.EOF) {
			errCh <- fmt.Errorf("client->upstream: %w", err)
		}
	}()

	// Upstream -> Client
	go func() {
		defer wg.Done()
		if err := p.pumpUpstreamToClient(runCtx, upOut, clientOut); err != nil && !errors.Is(err, io.EOF) {
			errCh <- fmt.Errorf("upstream->client: %w", err)
		}
	}()

	wg.Wait()
	cancel()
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

func (p *StdioProxy) pumpClientToUpstream(ctx context.Context, clientIn io.Reader, clientOut io.Writer, upIn io.Writer) error {
	reader := bufio.NewReaderSize(clientIn, 64*1024)
	for {
		line, err := readJSONLine(reader)
		if len(line) > 0 {
			if handleErr := p.handleClientLine(ctx, line, clientOut, upIn); handleErr != nil {
				return handleErr
			}
		}
		if err != nil {
			return err
		}
	}
}

func (p *StdioProxy) handleClientLine(ctx context.Context, line []byte, clientOut io.Writer, upIn io.Writer) error {
	msg, err := DecodeMessage(line)
	if err != nil {
		p.logger.Warn("invalid client json-rpc message", "error", err)
		errResp := NewErrorResponse(nil, ErrCodeParseError, err.Error(), nil)
		return p.writeClientMessage(clientOut, errResp)
	}

	start := time.Now()
	reqCtx := &RequestContext{
		SessionID:  p.cfg.SessionID,
		Server:     p.cfg.ServerName,
		Method:     msg.Method,
		Message:    msg.Clone(),
		ReceivedAt: start,
		Metadata:   make(map[string]any),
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
		}
		return err
	}
	encoded = append(encoded, '\n')
	if _, err := upIn.Write(encoded); err != nil {
		if forwarded.IsRequest() {
			p.deletePending(forwarded.IDKey())
		}
		return err
	}
	return nil
}

func (p *StdioProxy) pumpUpstreamToClient(ctx context.Context, upOut io.Reader, clientOut io.Writer) error {
	reader := bufio.NewReaderSize(upOut, 64*1024)
	for {
		line, err := readJSONLine(reader)
		if len(line) > 0 {
			if handleErr := p.handleUpstreamLine(ctx, line, clientOut); handleErr != nil {
				return handleErr
			}
		}
		if err != nil {
			return err
		}
	}
}

func (p *StdioProxy) handleUpstreamLine(ctx context.Context, line []byte, clientOut io.Writer) error {
	msg, err := DecodeMessage(line)
	if err != nil {
		p.logger.Warn("invalid upstream json-rpc message, forwarding raw", "error", err)
		return p.writeClientRawLine(clientOut, line)
	}

	// Server-initiated notifications or requests without a matching client request pass straight through.
	if msg.Method != "" && !msg.IsResponse() {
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
