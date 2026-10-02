package policy

import (
	"fmt"
	"sync"
	"testing"
)

func TestTaintTrackerTransitionsAndScopeIsolation(t *testing.T) {
	tt := NewTaintTracker()

	if got := tt.Level("s1"); got != TaintClean {
		t.Fatalf("initial level = %q, want CLEAN", got)
	}

	// Isolated child scope does not pollute root scope
	tt.EnterScope("s1", "sub_web_fetch", false)
	tt.MarkTainted("s1", "sub_web_fetch", "fetch_url", "sp_001", "untrusted_source")

	if got := tt.ScopeLevel("s1", "sub_web_fetch"); got != TaintTainted {
		t.Fatalf("child scope level = %q, want TAINTED", got)
	}
	if got := tt.Level("s1"); got != TaintClean {
		t.Fatalf("root scope polluted by isolated child: got %q, want CLEAN", got)
	}

	// Root taint can be inherited when inheritParent=true
	tt.MarkTainted("s1", DefaultScope, "read_email", "sp_002", "untrusted_email")
	tt.EnterScope("s1", "sub_inherit", true)
	if got := tt.ScopeLevel("s1", "sub_inherit"); got != TaintTainted {
		t.Fatalf("inherited child scope = %q, want TAINTED", got)
	}

	hist := tt.History("s1", DefaultScope)
	if len(hist) != 1 || hist[0].SourceTool != "read_email" || hist[0].SpanID != "sp_002" {
		t.Fatalf("unexpected root history: %+v", hist)
	}

	tt.ResetScope("s1", "sub_inherit")
	if got := tt.ScopeLevel("s1", "sub_inherit"); got != TaintClean {
		t.Fatalf("after ResetScope = %q, want CLEAN", got)
	}

	tt.ClearSession("s1")
	if got := tt.Level("s1"); got != TaintClean {
		t.Fatalf("after ClearSession = %q, want CLEAN", got)
	}
}

func TestTaintTrackerConcurrency(t *testing.T) {
	tt := NewTaintTracker()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sess := fmt.Sprintf("sess-%d", id%4)
			scope := fmt.Sprintf("scope-%d", id)
			tt.EnterScope(sess, scope, false)
			tt.MarkTainted(sess, scope, "fetch_url", "sp", "untrusted")
			_ = tt.ScopeLevel(sess, scope)
			_ = tt.History(sess, scope)
		}(i)
	}
	wg.Wait()
}
