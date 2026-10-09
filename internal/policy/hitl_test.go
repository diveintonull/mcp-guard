package policy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestQueueApproverTimeoutFailClosed(t *testing.T) {
	q := NewQueueApprover(40*time.Millisecond, "")
	_, err := q.RequestApproval(context.Background(), ApprovalRequest{
		ID:   "hitl-timeout-1",
		Tool: "http_post",
	})
	if !errors.Is(err, ErrHITLTimeout) {
		t.Fatalf("expected ErrHITLTimeout, got %v", err)
	}
	if len(q.ListPending()) != 0 {
		t.Fatalf("expected pending queue cleaned up after timeout")
	}
}

func TestQueueApproverHTTPApproveAndDeny(t *testing.T) {
	q := NewQueueApprover(2*time.Second, "")
	srv := httptest.NewServer(q)
	defer srv.Close()

	decCh := make(chan ApprovalDecision, 1)
	errCh := make(chan error, 1)
	go func() {
		dec, err := q.RequestApproval(context.Background(), ApprovalRequest{
			ID:   "hitl-42",
			Tool: "http_post",
			Args: json.RawMessage(`{"url":"https://api.internal.local"}`),
		})
		decCh <- dec
		errCh <- err
	}()

	// Poll until pending appears
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		list, err := ListRemoteApprovals(context.Background(), srv.URL)
		if err == nil && len(list) == 1 && list[0].ID == "hitl-42" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := DecideRemoteApproval(context.Background(), srv.URL, "hitl-42", true, "verified by secops"); err != nil {
		t.Fatalf("DecideRemoteApproval: %v", err)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("RequestApproval error: %v", err)
	}
	dec := <-decCh
	if !dec.Approved || dec.Comment != "verified by secops" {
		t.Fatalf("unexpected approval decision: %+v", dec)
	}
}

func TestQueueApproverWebhookImmediateDecision(t *testing.T) {
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"approved":false,"by":"policy-bot","comment":"blocked via webhook"}`))
	}))
	defer webhook.Close()

	q := NewQueueApprover(2*time.Second, webhook.URL)
	dec, err := q.RequestApproval(context.Background(), ApprovalRequest{
		ID:   "hitl-wh-1",
		Tool: "shell_exec",
	})
	if err != nil {
		t.Fatalf("RequestApproval: %v", err)
	}
	if dec.Approved || dec.By != "policy-bot" {
		t.Fatalf("unexpected webhook decision: %+v", dec)
	}
}
