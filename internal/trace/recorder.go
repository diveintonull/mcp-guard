package trace

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/diveintonull/mcp-guard/internal/protocol"
	_ "modernc.org/sqlite"
)

const defaultBufferSize = 4096

// Record matches the unified JSONL execution trace contract shared with downstream analyzers.
type Record struct {
	TraceID           string          `json:"trace_id"`
	SpanID            string          `json:"span_id"`
	Timestamp         string          `json:"timestamp"`
	Server            string          `json:"server"`
	Tool              string          `json:"tool"`
	Args              json.RawMessage `json:"args"`
	SessionTaint      string          `json:"session_taint"`
	Decision          string          `json:"decision"`
	PolicyRule        string          `json:"policy_rule"`
	GatewayOverheadMs float64         `json:"gateway_overhead_ms"`
	ResponseStatus    string          `json:"response_status"`
	RedactedFields    []string        `json:"redacted_fields"`
}

// RecorderConfig configures the asynchronous JSONL + SQLite trace recorder.
type RecorderConfig struct {
	Dir           string
	BufferSize    int
	DisableSQLite bool
}

type jsonlWriter struct {
	file *os.File
	buf  *bufio.Writer
}

// Recorder persists execution traces asynchronously without blocking the proxy hot path.
type Recorder struct {
	dir       string
	ch        chan Record
	db        *sql.DB
	files     map[string]*jsonlWriter
	dropped   atomic.Int64
	closed    atomic.Bool
	closeMu   sync.RWMutex
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// NewRecorder initializes trace storage and starts the background writer goroutine.
func NewRecorder(cfg RecorderConfig) (*Recorder, error) {
	if cfg.Dir == "" {
		cfg.Dir = "traces"
	}
	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("create trace dir %q: %w", cfg.Dir, err)
	}
	bufSize := cfg.BufferSize
	if bufSize <= 0 {
		bufSize = defaultBufferSize
	}

	var db *sql.DB
	if !cfg.DisableSQLite {
		dbPath := filepath.Join(cfg.Dir, "traces.db")
		var err error
		db, err = sql.Open("sqlite", dbPath)
		if err != nil {
			return nil, fmt.Errorf("open trace sqlite %q: %w", dbPath, err)
		}
		if err := initTraceSchema(db); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	r := &Recorder{
		dir:   cfg.Dir,
		ch:    make(chan Record, bufSize),
		db:    db,
		files: make(map[string]*jsonlWriter),
	}
	r.wg.Add(1)
	go r.worker()
	return r, nil
}

func initTraceSchema(db *sql.DB) error {
	stmts := []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA synchronous=NORMAL;`,
		`PRAGMA busy_timeout=5000;`,
		`CREATE TABLE IF NOT EXISTS trace_spans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			trace_id TEXT NOT NULL,
			span_id TEXT NOT NULL,
			timestamp TEXT NOT NULL,
			server TEXT NOT NULL,
			tool TEXT NOT NULL,
			args_json TEXT NOT NULL,
			session_taint TEXT NOT NULL,
			decision TEXT NOT NULL,
			policy_rule TEXT NOT NULL,
			gateway_overhead_ms REAL NOT NULL,
			response_status TEXT NOT NULL,
			redacted_fields_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_trace_id ON trace_spans(trace_id);`,
		`CREATE INDEX IF NOT EXISTS idx_timestamp ON trace_spans(timestamp);`,
		`CREATE INDEX IF NOT EXISTS idx_decision ON trace_spans(decision);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return fmt.Errorf("init trace schema (%s): %w", s, err)
		}
	}
	return nil
}

// Record enqueues a trace record asynchronously. It never blocks the caller.
func (r *Recorder) Record(rec Record) bool {
	if r == nil {
		return false
	}
	normalizeRecord(&rec)

	r.closeMu.RLock()
	defer r.closeMu.RUnlock()
	if r.closed.Load() {
		r.dropped.Add(1)
		return false
	}
	select {
	case r.ch <- rec:
		return true
	default:
		r.dropped.Add(1)
		return false
	}
}

// Dropped returns the count of trace records dropped due to full buffer or closed recorder.
func (r *Recorder) Dropped() int64 {
	if r == nil {
		return 0
	}
	return r.dropped.Load()
}

// Close flushes all queued records and closes open JSONL files and SQLite connections.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	var closeErr error
	r.closeOnce.Do(func() {
		r.closeMu.Lock()
		r.closed.Store(true)
		close(r.ch)
		r.closeMu.Unlock()

		r.wg.Wait()
		for _, jw := range r.files {
			if err := jw.buf.Flush(); err != nil && closeErr == nil {
				closeErr = err
			}
			if err := jw.file.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		if r.db != nil {
			if err := r.db.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

func (r *Recorder) worker() {
	defer r.wg.Done()
	batch := make([]Record, 0, 64)
	for rec := range r.ch {
		batch = append(batch[:0], rec)
	drainLoop:
		for len(batch) < 64 {
			select {
			case next, ok := <-r.ch:
				if !ok {
					break drainLoop
				}
				batch = append(batch, next)
			default:
				break drainLoop
			}
		}
		r.writeBatch(batch)
	}
}

func (r *Recorder) writeBatch(batch []Record) {
	for _, rec := range batch {
		r.appendJSONL(rec)
	}
	for _, jw := range r.files {
		_ = jw.buf.Flush()
	}
	if r.db == nil || len(batch) == 0 {
		return
	}
	tx, err := r.db.Begin()
	if err != nil {
		return
	}
	stmt, err := tx.Prepare(`INSERT INTO trace_spans (
		trace_id, span_id, timestamp, server, tool, args_json,
		session_taint, decision, policy_rule, gateway_overhead_ms,
		response_status, redacted_fields_json
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return
	}
	for _, rec := range batch {
		rfJSON, _ := json.Marshal(rec.RedactedFields)
		_, _ = stmt.Exec(
			rec.TraceID,
			rec.SpanID,
			rec.Timestamp,
			rec.Server,
			rec.Tool,
			string(rec.Args),
			rec.SessionTaint,
			rec.Decision,
			rec.PolicyRule,
			rec.GatewayOverheadMs,
			rec.ResponseStatus,
			string(rfJSON),
		)
	}
	_ = stmt.Close()
	_ = tx.Commit()
}

func (r *Recorder) appendJSONL(rec Record) {
	jw, err := r.getOrOpenFile(rec.TraceID)
	if err != nil {
		return
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_, _ = jw.buf.Write(line)
	_ = jw.buf.WriteByte('\n')
}

func (r *Recorder) getOrOpenFile(traceID string) (*jsonlWriter, error) {
	safe := sanitizeTraceID(traceID)
	if jw, ok := r.files[safe]; ok {
		return jw, nil
	}
	path := filepath.Join(r.dir, safe+".jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	jw := &jsonlWriter{file: f, buf: bufio.NewWriterSize(f, 32*1024)}
	r.files[safe] = jw
	return jw, nil
}

func normalizeRecord(rec *Record) {
	if rec.TraceID == "" {
		rec.TraceID = "run_default"
	}
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	if len(rec.Args) == 0 {
		rec.Args = json.RawMessage(`{}`)
	}
	if rec.SessionTaint == "" {
		rec.SessionTaint = "CLEAN"
	}
	if rec.Decision == "" {
		rec.Decision = "ALLOW"
	}
	if rec.PolicyRule == "" {
		rec.PolicyRule = "default"
	}
	if rec.ResponseStatus == "" {
		rec.ResponseStatus = "ok"
	}
	if rec.RedactedFields == nil {
		rec.RedactedFields = []string{}
	}
	rec.GatewayOverheadMs = math.Round(rec.GatewayOverheadMs*1000) / 1000
}

func sanitizeTraceID(traceID string) string {
	cleaned := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, traceID)
	if cleaned == "" {
		return "run_default"
	}
	return cleaned
}

// TraceInterceptor observes MCP proxy traffic and emits async trace records.
type TraceInterceptor struct {
	Recorder    *Recorder
	TraceID     string
	TaintLookup func(sessionID string) string
	spanSeq     atomic.Uint64
}

// OnRequest implements protocol.Interceptor.
func (t *TraceInterceptor) OnRequest(_ context.Context, reqCtx *protocol.RequestContext) (*protocol.Message, error) {
	if reqCtx != nil && reqCtx.Metadata != nil {
		reqCtx.Metadata["trace_req_start"] = time.Now()
	}
	return nil, nil
}

// OnBlocked implements protocol.BlockObserver for requests short-circuited before reaching upstream.
func (t *TraceInterceptor) OnBlocked(_ context.Context, reqCtx *protocol.RequestContext, blockResp *protocol.Message, overhead time.Duration) {
	if t == nil || t.Recorder == nil || reqCtx == nil {
		return
	}
	if !shouldTraceMethod(reqCtx.Method) {
		return
	}
	toolName, args := extractToolAndArgs(reqCtx.Method, reqCtx.Message)
	decision := metaString(reqCtx.Metadata, "decision")
	if decision == "" {
		decision = inferDecisionFromError(blockResp)
	}
	rule := metaString(reqCtx.Metadata, "policy_rule")
	if rule == "" {
		rule = "policy_blocked"
	}
	taint := t.resolveTaint(reqCtx.SessionID, reqCtx.Metadata)

	t.Recorder.Record(Record{
		TraceID:           t.traceID(reqCtx.SessionID),
		SpanID:            t.nextSpanID(),
		Timestamp:         time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Server:            reqCtx.Server,
		Tool:              toolName,
		Args:              args,
		SessionTaint:      taint,
		Decision:          decision,
		PolicyRule:        rule,
		GatewayOverheadMs: float64(overhead.Microseconds()) / 1000.0,
		ResponseStatus:    "blocked",
		RedactedFields:    []string{},
	})
}

// OnResponse implements protocol.Interceptor for upstream responses.
func (t *TraceInterceptor) OnResponse(_ context.Context, respCtx *protocol.ResponseContext) (*protocol.Message, error) {
	if t == nil || t.Recorder == nil || respCtx == nil {
		return nil, nil
	}
	if !shouldTraceMethod(respCtx.Method) {
		return nil, nil
	}

	toolName, args := extractToolAndArgs(respCtx.Method, respCtx.Request)
	decision := metaString(respCtx.Metadata, "decision")
	rule := metaString(respCtx.Metadata, "policy_rule")
	status := "ok"
	if respCtx.Response != nil && respCtx.Response.Error != nil {
		if decision == "" {
			decision = inferDecisionFromError(respCtx.Response)
		}
		if respCtx.Response.Error.Code == protocol.ErrCodeLockViolation || respCtx.Response.Error.Code == protocol.ErrCodePoisonDetected {
			status = "blocked"
		} else {
			status = "error"
		}
	}
	if decision == "" {
		decision = "ALLOW"
	}
	if rule == "" {
		if decision == "ALLOW" {
			rule = "default_allow"
		} else {
			rule = "gateway_guard"
		}
	}

	var redacted []string
	if rf, ok := respCtx.Metadata["redacted_fields"].([]string); ok {
		redacted = append([]string(nil), rf...)
	}

	taint := t.resolveTaint(respCtx.SessionID, respCtx.Metadata)
	overhead := respCtx.GatewayOverhead
	if start, ok := respCtx.Metadata["trace_req_start"].(time.Time); ok && overhead == 0 {
		overhead = time.Since(start) - respCtx.UpstreamDuration
		if overhead < 0 {
			overhead = 0
		}
	}

	t.Recorder.Record(Record{
		TraceID:           t.traceID(respCtx.SessionID),
		SpanID:            t.nextSpanID(),
		Timestamp:         time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Server:            respCtx.Server,
		Tool:              toolName,
		Args:              args,
		SessionTaint:      taint,
		Decision:          decision,
		PolicyRule:        rule,
		GatewayOverheadMs: float64(overhead.Microseconds()) / 1000.0,
		ResponseStatus:    status,
		RedactedFields:    redacted,
	})
	return nil, nil
}

func (t *TraceInterceptor) traceID(sessionID string) string {
	if t.TraceID != "" {
		return t.TraceID
	}
	if sessionID != "" {
		return sessionID
	}
	return "run_default"
}

func (t *TraceInterceptor) nextSpanID() string {
	seq := t.spanSeq.Add(1)
	return fmt.Sprintf("sp_%03d", seq)
}

func (t *TraceInterceptor) resolveTaint(sessionID string, meta map[string]any) string {
	if s := metaString(meta, "session_taint"); s != "" {
		return s
	}
	if t.TaintLookup != nil {
		if s := t.TaintLookup(sessionID); s != "" {
			return s
		}
	}
	return "CLEAN"
}

func shouldTraceMethod(method string) bool {
	return method == protocol.MethodToolsCall || method == protocol.MethodToolsList
}

func extractToolAndArgs(method string, req *protocol.Message) (string, json.RawMessage) {
	if method == protocol.MethodToolsList {
		return protocol.MethodToolsList, json.RawMessage(`{}`)
	}
	if req == nil || len(req.Params) == 0 {
		return method, json.RawMessage(`{}`)
	}
	var params protocol.ToolCallParams
	if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
		return method, json.RawMessage(`{}`)
	}
	args := params.Arguments
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return params.Name, args
}

func inferDecisionFromError(msg *protocol.Message) string {
	if msg == nil || msg.Error == nil {
		return "DENY"
	}
	switch msg.Error.Code {
	case protocol.ErrCodeLockViolation, protocol.ErrCodePoisonDetected:
		return "LOCK_BLOCKED"
	case protocol.ErrCodeHITLDenied, protocol.ErrCodeHITLTimeout:
		return "HITL_DENIED"
	default:
		return "DENY"
	}
}

func metaString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
