package policy

import (
	"sync"
	"time"
)

// TaintLevel represents the trust watermark of a session or isolated sub-scope.
type TaintLevel string

const (
	TaintClean   TaintLevel = "CLEAN"
	TaintTainted TaintLevel = "TAINTED"

	DefaultScope = "root"
)

// TaintEvent records why and when a scope transitioned to TAINTED.
type TaintEvent struct {
	SourceTool string    `json:"source_tool"`
	SpanID     string    `json:"span_id,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

type scopeState struct {
	level        TaintLevel
	events       []TaintEvent
	taintedCalls map[string]int
}

// TaintTracker maintains session-level and sub-scope trust watermarks thread-safely.
type TaintTracker struct {
	mu       sync.RWMutex
	sessions map[string]map[string]*scopeState
}

// NewTaintTracker constructs an initialized TaintTracker.
func NewTaintTracker() *TaintTracker {
	return &TaintTracker{
		sessions: make(map[string]map[string]*scopeState),
	}
}

// Level returns the taint level of the session's root scope.
func (t *TaintTracker) Level(sessionID string) TaintLevel {
	return t.ScopeLevel(sessionID, DefaultScope)
}

// ScopeLevel returns the taint level for (sessionID, scopeID), defaulting to CLEAN.
func (t *TaintTracker) ScopeLevel(sessionID, scopeID string) TaintLevel {
	if t == nil {
		return TaintClean
	}
	scopeID = normalizeScope(scopeID)
	t.mu.RLock()
	defer t.mu.RUnlock()

	scopes, ok := t.sessions[sessionID]
	if !ok {
		return TaintClean
	}
	st, ok := scopes[scopeID]
	if !ok || st.level == "" {
		return TaintClean
	}
	return st.level
}

// MarkTainted transitions (sessionID, scopeID) to TAINTED and appends provenance metadata.
func (t *TaintTracker) MarkTainted(sessionID, scopeID, sourceTool, spanID, reason string) {
	if t == nil {
		return
	}
	scopeID = normalizeScope(scopeID)
	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.ensureScopeLocked(sessionID, scopeID)
	st.level = TaintTainted
	st.events = append(st.events, TaintEvent{
		SourceTool: sourceTool,
		SpanID:     spanID,
		Reason:     reason,
		Timestamp:  time.Now().UTC(),
	})
}

// EnterScope initializes a child scope, optionally inheriting taint from the root scope.
// When inheritParent is false, untrusted reads inside scopeID remain isolated from DefaultScope.
func (t *TaintTracker) EnterScope(sessionID, scopeID string, inheritParent bool) {
	if t == nil {
		return
	}
	scopeID = normalizeScope(scopeID)
	t.mu.Lock()
	defer t.mu.Unlock()

	scopes, ok := t.sessions[sessionID]
	if !ok {
		scopes = make(map[string]*scopeState)
		t.sessions[sessionID] = scopes
	}
	st := &scopeState{level: TaintClean}
	if inheritParent {
		if root, hasRoot := scopes[DefaultScope]; hasRoot && root.level == TaintTainted {
			st.level = TaintTainted
			st.events = append(st.events, root.events...)
		}
	}
	scopes[scopeID] = st
}

// EnsureScope initializes scopeID if missing, and when inheritParent is true
// ensures any root taint is inherited (preventing taint escape via sub-scopes).
func (t *TaintTracker) EnsureScope(sessionID, scopeID string, inheritParent bool) {
	if t == nil {
		return
	}
	scopeID = normalizeScope(scopeID)
	t.mu.Lock()
	defer t.mu.Unlock()

	scopes, ok := t.sessions[sessionID]
	if !ok {
		scopes = make(map[string]*scopeState)
		t.sessions[sessionID] = scopes
	}
	st, exists := scopes[scopeID]
	if !exists {
		st = &scopeState{level: TaintClean, taintedCalls: make(map[string]int)}
		scopes[scopeID] = st
	}
	if inheritParent && scopeID != DefaultScope {
		if root, hasRoot := scopes[DefaultScope]; hasRoot && root.level == TaintTainted {
			if st.level != TaintTainted {
				st.level = TaintTainted
				st.events = append(st.events, root.events...)
			}
		}
	}
}

// ResetScope clears taint state for a single scope back to CLEAN.
func (t *TaintTracker) ResetScope(sessionID, scopeID string) {
	if t == nil {
		return
	}
	scopeID = normalizeScope(scopeID)
	t.mu.Lock()
	defer t.mu.Unlock()

	if scopes, ok := t.sessions[sessionID]; ok {
		delete(scopes, scopeID)
	}
}

// ClearSession removes all taint state for sessionID.
func (t *TaintTracker) ClearSession(sessionID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.sessions, sessionID)
}

// History returns a copy of taint events recorded for (sessionID, scopeID).
func (t *TaintTracker) History(sessionID, scopeID string) []TaintEvent {
	if t == nil {
		return nil
	}
	scopeID = normalizeScope(scopeID)
	t.mu.RLock()
	defer t.mu.RUnlock()

	scopes, ok := t.sessions[sessionID]
	if !ok {
		return nil
	}
	st, ok := scopes[scopeID]
	if !ok || len(st.events) == 0 {
		return nil
	}
	out := make([]TaintEvent, len(st.events))
	copy(out, st.events)
	return out
}

func (t *TaintTracker) ensureScopeLocked(sessionID, scopeID string) *scopeState {
	scopes, ok := t.sessions[sessionID]
	if !ok {
		scopes = make(map[string]*scopeState)
		t.sessions[sessionID] = scopes
	}
	st, ok := scopes[scopeID]
	if !ok {
		st = &scopeState{level: TaintClean, taintedCalls: make(map[string]int)}
		scopes[scopeID] = st
	}
	if st.taintedCalls == nil {
		st.taintedCalls = make(map[string]int)
	}
	return st
}

// IncrementTaintedCall increments and returns the invocation count for toolName while tainted.
func (t *TaintTracker) IncrementTaintedCall(sessionID, scopeID, toolName string) int {
	if t == nil {
		return 0
	}
	scopeID = normalizeScope(scopeID)
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.ensureScopeLocked(sessionID, scopeID)
	st.taintedCalls[toolName]++
	return st.taintedCalls[toolName]
}

func normalizeScope(scopeID string) string {
	if scopeID == "" {
		return DefaultScope
	}
	return scopeID
}
