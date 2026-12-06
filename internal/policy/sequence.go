package policy

import (
	"fmt"
	"regexp"
	"sync"
	"time"
)

// SequenceRule defines a temporal multi-step attack-chain constraint:
// if any tool in AfterTools was called (optionally matching AfterArgPattern)
// within Window, then subsequent calls to BlockTools trigger Action.
type SequenceRule struct {
	Name            string        `yaml:"name"`
	AfterTools      []string      `yaml:"after_tools"`
	AfterArgPattern string        `yaml:"after_arg_pattern"`
	BlockTools      []string      `yaml:"block_tools"`
	Action          Action        `yaml:"action"`
	Window          string        `yaml:"window"`
	WindowDuration  time.Duration `yaml:"-"`

	compiledAfterArg *regexp.Regexp
	afterToolSet     map[string]bool
	blockToolSet     map[string]bool
}

type callHistoryEntry struct {
	tool      string
	argsText  string
	argValues []string
	timestamp time.Time
}

type egressByteRecord struct {
	bytes     int
	timestamp time.Time
}

type scopeSequenceState struct {
	history      []callHistoryEntry
	egressRecord []egressByteRecord
}

// SequenceTracker maintains bounded per-(session, scope) tool-call history and
// sliding-window tainted egress byte budgets for temporal state-machine policies.
type SequenceTracker struct {
	mu           sync.Mutex
	maxPerScope  int
	nowFn        func() time.Time
	sessions     map[string]map[string]*scopeSequenceState
}

// NewSequenceTracker creates a SequenceTracker with bounded history.
func NewSequenceTracker() *SequenceTracker {
	return &SequenceTracker{
		maxPerScope: 256,
		nowFn:       time.Now,
		sessions:    make(map[string]map[string]*scopeSequenceState),
	}
}

// RecordCall appends an executed tool call to the (sessionID, scopeID) history.
func (s *SequenceTracker) RecordCall(sessionID, scopeID, toolName, argsText string, argValues []string) {
	if s == nil || sessionID == "" || toolName == "" {
		return
	}
	scopeID = normalizeScope(scopeID)
	now := s.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.ensureScopeLocked(sessionID, scopeID)
	valsCopy := make([]string, len(argValues))
	copy(valsCopy, argValues)
	st.history = append(st.history, callHistoryEntry{
		tool:      toolName,
		argsText:  argsText,
		argValues: valsCopy,
		timestamp: now,
	})
	if len(st.history) > s.maxPerScope {
		st.history = st.history[len(st.history)-s.maxPerScope:]
	}
}

// CheckRules evaluates configured SequenceRules against prior history for (sessionID, scopeID).
func (s *SequenceTracker) CheckRules(sessionID, scopeID, toolName string, rules []SequenceRule, taint TaintLevel) (Decision, bool) {
	if s == nil || len(rules) == 0 || sessionID == "" {
		return Decision{}, false
	}
	scopeID = normalizeScope(scopeID)
	now := s.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()
	scopes, ok := s.sessions[sessionID]
	if !ok {
		return Decision{}, false
	}
	st, ok := scopes[scopeID]
	if !ok || len(st.history) == 0 {
		return Decision{}, false
	}

	for _, rule := range rules {
		if !rule.blockToolSet[toolName] {
			continue
		}
		for i := len(st.history) - 1; i >= 0; i-- {
			entry := st.history[i]
			if rule.WindowDuration > 0 && now.Sub(entry.timestamp) > rule.WindowDuration {
				break
			}
			if !rule.afterToolSet[entry.tool] {
				continue
			}
			if rule.compiledAfterArg != nil && !matchesCallArgs(rule.compiledAfterArg, entry) {
				continue
			}
			act := rule.Action
			if act == "" {
				act = ActionDeny
			}
			return Decision{
				Action: act,
				Rule:   "sequence_" + rule.Name,
				Reason: fmt.Sprintf("temporal rule %q blocked %q after prior call to %q", rule.Name, toolName, entry.tool),
				Taint:  taint,
			}, true
		}
	}
	return Decision{}, false
}

// AddEgressBytes adds byteCount to the sliding-window tainted egress ledger and returns the new window total.
func (s *SequenceTracker) AddEgressBytes(sessionID, scopeID string, byteCount int, window time.Duration) int {
	if s == nil || sessionID == "" || byteCount <= 0 {
		return 0
	}
	if window <= 0 {
		window = 10 * time.Minute
	}
	scopeID = normalizeScope(scopeID)
	now := s.nowFn()

	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.ensureScopeLocked(sessionID, scopeID)

	cutoff := now.Add(-window)
	kept := st.egressRecord[:0]
	total := 0
	for _, rec := range st.egressRecord {
		if !rec.timestamp.Before(cutoff) {
			kept = append(kept, rec)
			total += rec.bytes
		}
	}
	kept = append(kept, egressByteRecord{bytes: byteCount, timestamp: now})
	total += byteCount
	st.egressRecord = kept
	return total
}

// ClearSession removes all temporal sequence history and egress budgets for sessionID.
func (s *SequenceTracker) ClearSession(sessionID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sessionID)
}

func matchesCallArgs(re *regexp.Regexp, entry callHistoryEntry) bool {
	if re.MatchString(entry.argsText) {
		return true
	}
	for _, v := range entry.argValues {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

func (s *SequenceTracker) ensureScopeLocked(sessionID, scopeID string) *scopeSequenceState {
	scopes, ok := s.sessions[sessionID]
	if !ok {
		scopes = make(map[string]*scopeSequenceState)
		s.sessions[sessionID] = scopes
	}
	st, ok := scopes[scopeID]
	if !ok {
		st = &scopeSequenceState{}
		scopes[scopeID] = st
	}
	return st
}
