package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/diveintonull/mcp-guard/internal/trace"
)

// PolicyDiffChange captures a single historical tool call whose decision changed between old and new policies.
type PolicyDiffChange struct {
	TraceID   string          `json:"trace_id"`
	SpanID    string          `json:"span_id"`
	Tool      string          `json:"tool"`
	Args      json.RawMessage `json:"args"`
	OldAction Action          `json:"old_action"`
	OldRule   string          `json:"old_rule"`
	NewAction Action          `json:"new_action"`
	NewRule   string          `json:"new_rule"`
	Direction string          `json:"direction"` // tightened | loosened | rule_changed
}

// PolicyDiffReport summarizes shadow-mode offline replay comparing oldCfg vs newCfg over historical traces.
type PolicyDiffReport struct {
	TotalReplayed    int                `json:"total_replayed"`
	Unchanged        int                `json:"unchanged"`
	NewlyBlocked     int                `json:"newly_blocked"`
	NewlyAllowed     int                `json:"newly_allowed"`
	EscalatedToHITL  int                `json:"escalated_to_hitl"`
	TransitionCounts map[string]int     `json:"transition_counts"`
	Changes          []PolicyDiffChange `json:"changes"`
}

// DiffPoliciesOnTraces replays recorded MCP traces sequentially per TraceID against both oldCfg
// and newCfg to quantify policy tightening/regression impact before deploying newCfg in production.
func DiffPoliciesOnTraces(oldCfg, newCfg *PolicyConfig, records []trace.Record) PolicyDiffReport {
	oldEng := NewEngine(oldCfg)
	newEng := NewEngine(newCfg)

	report := PolicyDiffReport{
		TransitionCounts: make(map[string]int),
	}

	for _, rec := range records {
		if rec.Tool == "" || strings.HasPrefix(rec.Tool, "tools/") || rec.Tool == "initialize" {
			continue
		}
		report.TotalReplayed++
		sessID := rec.TraceID
		if sessID == "" {
			sessID = "default"
		}
		args := rec.Args
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}

		oldDec := oldEng.Evaluate(sessID, DefaultScope, rec.Tool, args)
		newDec := newEng.Evaluate(sessID, DefaultScope, rec.Tool, args)

		// Replay state transitions for calls permitted under each policy
		if oldDec.Action == ActionAllow {
			oldEng.ObserveResponse(context.Background(), sessID, DefaultScope, rec.Tool, rec.SpanID, args, "")
		}
		if newDec.Action == ActionAllow {
			newEng.ObserveResponse(context.Background(), sessID, DefaultScope, rec.Tool, rec.SpanID, args, "")
		}

		if oldDec.Action == newDec.Action {
			report.Unchanged++
			continue
		}

		transKey := fmt.Sprintf("%s -> %s", oldDec.Action, newDec.Action)
		report.TransitionCounts[transKey]++

		dir := "rule_changed"
		if oldDec.Action == ActionAllow && newDec.Action == ActionDeny {
			report.NewlyBlocked++
			dir = "tightened"
		} else if oldDec.Action == ActionAllow && newDec.Action == ActionHITL {
			report.EscalatedToHITL++
			dir = "tightened"
		} else if (oldDec.Action == ActionDeny || oldDec.Action == ActionHITL) && newDec.Action == ActionAllow {
			report.NewlyAllowed++
			dir = "loosened"
		} else if actionSeverity(newDec.Action) > actionSeverity(oldDec.Action) {
			dir = "tightened"
		} else {
			dir = "loosened"
		}

		report.Changes = append(report.Changes, PolicyDiffChange{
			TraceID:   rec.TraceID,
			SpanID:    rec.SpanID,
			Tool:      rec.Tool,
			Args:      args,
			OldAction: oldDec.Action,
			OldRule:   oldDec.Rule,
			NewAction: newDec.Action,
			NewRule:   newDec.Rule,
			Direction: dir,
		})
	}
	return report
}

// FormatPolicyDiff writes a concise human-readable shadow-mode policy diff report.
func FormatPolicyDiff(rep PolicyDiffReport, w io.Writer) error {
	if _, err := fmt.Fprintf(w,
		"Shadow-Mode Policy Diff: replayed=%d unchanged=%d newly_blocked=%d escalated_hitl=%d newly_allowed=%d\n",
		rep.TotalReplayed, rep.Unchanged, rep.NewlyBlocked, rep.EscalatedToHITL, rep.NewlyAllowed,
	); err != nil {
		return err
	}
	if len(rep.Changes) == 0 {
		_, err := fmt.Fprintln(w, "No decision changes detected.")
		return err
	}
	_, _ = fmt.Fprintln(w, strings.Repeat("-", 96))
	for _, ch := range rep.Changes {
		_, err := fmt.Fprintf(w, "[%-9s] %s/%s | tool=%-18s | %s (%s) -> %s (%s)\n",
			strings.ToUpper(ch.Direction), ch.TraceID, ch.SpanID, ch.Tool,
			ch.OldAction, ch.OldRule, ch.NewAction, ch.NewRule,
		)
		if err != nil {
			return err
		}
	}
	return nil
}
