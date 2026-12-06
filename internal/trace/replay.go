package trace

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

// TraceSummary provides high-level statistics for a recorded trace_id.
type TraceSummary struct {
	TraceID      string `json:"trace_id"`
	SpanCount    int    `json:"span_count"`
	BlockedCount int    `json:"blocked_count"`
	TaintedSpans int    `json:"tainted_spans"`
	FirstSeen    string `json:"first_seen"`
	LastSeen     string `json:"last_seen"`
}

// LoadTrace loads all spans for traceID from SQLite if present, falling back to JSONL.
func LoadTrace(dir, traceID string) ([]Record, error) {
	if dir == "" {
		dir = "traces"
	}
	dbPath := filepath.Join(dir, "traces.db")
	if _, err := os.Stat(dbPath); err == nil {
		recs, err := loadFromSQLite(dbPath, traceID)
		if err == nil && len(recs) > 0 {
			return recs, nil
		}
	}

	jsonlPath := filepath.Join(dir, sanitizeTraceID(traceID)+".jsonl")
	return loadFromJSONL(jsonlPath)
}

// LoadAllTraces loads all recorded spans across all trace IDs in dir (for shadow-mode policy diff).
func LoadAllTraces(dir string) ([]Record, error) {
	summaries, err := ListTraces(dir)
	if err != nil {
		return nil, err
	}
	var all []Record
	for _, s := range summaries {
		recs, lErr := LoadTrace(dir, s.TraceID)
		if lErr != nil {
			continue
		}
		all = append(all, recs...)
	}
	return all, nil
}

// ListTraces returns summaries of all traces stored in SQLite or JSONL files.
func ListTraces(dir string) ([]TraceSummary, error) {
	if dir == "" {
		dir = "traces"
	}
	dbPath := filepath.Join(dir, "traces.db")
	if _, err := os.Stat(dbPath); err == nil {
		summaries, err := listFromSQLite(dbPath)
		if err == nil && len(summaries) > 0 {
			return summaries, nil
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read trace dir %q: %w", dir, err)
	}
	var summaries []TraceSummary
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		traceID := strings.TrimSuffix(entry.Name(), ".jsonl")
		recs, loadErr := loadFromJSONL(filepath.Join(dir, entry.Name()))
		if loadErr != nil || len(recs) == 0 {
			continue
		}
		summaries = append(summaries, summarizeRecords(traceID, recs))
	}
	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].FirstSeen < summaries[j].FirstSeen
	})
	return summaries, nil
}

// FormatTimeline writes a human-readable execution & security timeline for replay CLI output.
func FormatTimeline(records []Record, w io.Writer) error {
	if len(records) == 0 {
		_, err := fmt.Fprintln(w, "No trace spans found.")
		return err
	}
	traceID := records[0].TraceID
	if _, err := fmt.Fprintf(w, "Trace: %s (%d spans)\n", traceID, len(records)); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, strings.Repeat("-", 96)); err != nil {
		return err
	}
	prevTaint := "CLEAN"
	for _, rec := range records {
		taintBadge := rec.SessionTaint
		if rec.SessionTaint == "TAINTED" && prevTaint != "TAINTED" {
			taintBadge = "TAINTED (!)"
		}
		prevTaint = rec.SessionTaint

		redactInfo := ""
		if len(rec.RedactedFields) > 0 {
			redactInfo = fmt.Sprintf(" redacted=[%s]", strings.Join(rec.RedactedFields, ","))
		}
		line := fmt.Sprintf("[%s] %s | %-16s | %-16s | %-11s | %-12s | rule=%s | %.2fms | status=%s%s\n",
			rec.SpanID,
			rec.Timestamp,
			rec.Server,
			rec.Tool,
			taintBadge,
			rec.Decision,
			rec.PolicyRule,
			rec.GatewayOverheadMs,
			rec.ResponseStatus,
			redactInfo,
		)
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
	}
	return nil
}

// ExportJSONL writes records as newline-delimited JSON.
func ExportJSONL(records []Record, w io.Writer) error {
	for _, rec := range records {
		normalizeRecord(&rec)
		b, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		b = append(b, '\n')
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return nil
}

func loadFromSQLite(dbPath, traceID string) ([]Record, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	rows, err := db.Query(`SELECT
		trace_id, span_id, timestamp, server, tool, args_json,
		session_taint, decision, policy_rule, gateway_overhead_ms,
		response_status, redacted_fields_json, prev_hash, entry_hash
		FROM trace_spans WHERE trace_id = ? ORDER BY id ASC`, traceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Record
	for rows.Next() {
		var rec Record
		var argsStr, redactedStr string
		if err := rows.Scan(
			&rec.TraceID,
			&rec.SpanID,
			&rec.Timestamp,
			&rec.Server,
			&rec.Tool,
			&argsStr,
			&rec.SessionTaint,
			&rec.Decision,
			&rec.PolicyRule,
			&rec.GatewayOverheadMs,
			&rec.ResponseStatus,
			&redactedStr,
			&rec.PrevHash,
			&rec.EntryHash,
		); err != nil {
			return nil, err
		}
		rec.Args = json.RawMessage(argsStr)
		_ = json.Unmarshal([]byte(redactedStr), &rec.RedactedFields)
		normalizeRecord(&rec)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func listFromSQLite(dbPath string) ([]TraceSummary, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	rows, err := db.Query(`SELECT
		trace_id,
		COUNT(*) AS span_count,
		SUM(CASE WHEN decision != 'ALLOW' AND decision != 'HITL_APPROVED' THEN 1 ELSE 0 END) AS blocked_count,
		SUM(CASE WHEN session_taint = 'TAINTED' THEN 1 ELSE 0 END) AS tainted_spans,
		MIN(timestamp) AS first_seen,
		MAX(timestamp) AS last_seen
		FROM trace_spans
		GROUP BY trace_id
		ORDER BY first_seen ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []TraceSummary
	for rows.Next() {
		var s TraceSummary
		if err := rows.Scan(&s.TraceID, &s.SpanCount, &s.BlockedCount, &s.TaintedSpans, &s.FirstSeen, &s.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func loadFromJSONL(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open trace file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var out []Record
	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := strings.TrimSpace(string(line))
		if trimmed != "" {
			var rec Record
			if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
				return nil, fmt.Errorf("decode trace jsonl line: %w", err)
			}
			normalizeRecord(&rec)
			out = append(out, rec)
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return nil, readErr
		}
	}
	return out, nil
}

func summarizeRecords(traceID string, recs []Record) TraceSummary {
	s := TraceSummary{
		TraceID:   traceID,
		SpanCount: len(recs),
		FirstSeen: recs[0].Timestamp,
		LastSeen:  recs[len(recs)-1].Timestamp,
	}
	for _, rec := range recs {
		if rec.Decision != "ALLOW" && rec.Decision != "HITL_APPROVED" {
			s.BlockedCount++
		}
		if rec.SessionTaint == "TAINTED" {
			s.TaintedSpans++
		}
	}
	return s
}
