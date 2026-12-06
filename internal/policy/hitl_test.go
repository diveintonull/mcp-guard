package policy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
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
		list, err := ListRemoteApprovals(context.Background(), srv.URL, q.AuthToken)
		if err == nil && len(list) == 1 && list[0].ID == "hitl-42" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := DecideRemoteApproval(context.Background(), srv.URL, q.AuthToken, "hitl-42", true, "verified by secops"); err != nil {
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

func TestQueueApproverRandomIDAuthAndCSRF(t *testing.T) {
	id1, id2 := NewHITLID(), NewHITLID()
	re := regexp.MustCompile(`^hitl-[0-9a-f]{32}$`)
	if !re.MatchString(id1) || !re.MatchString(id2) || id1 == id2 {
		t.Fatalf("expected distinct 128-bit random hitl IDs, got %q and %q", id1, id2)
	}

	q := NewQueueApprover(2*time.Second, "")
	srv := httptest.NewServer(q)
	defer srv.Close()

	// Unauthenticated requests must fail with 401
	if _, err := ListRemoteApprovals(context.Background(), srv.URL, ""); err == nil {
		t.Fatalf("expected unauthenticated ListRemoteApprovals to fail")
	}
	if err := DecideRemoteApproval(context.Background(), srv.URL, "wrong-token", id1, true, "hijack"); err == nil {
		t.Fatalf("expected wrong-token DecideRemoteApproval to fail")
	}

	// Wrong Content-Type must fail with 415
	reqCT, _ := http.NewRequest(http.MethodPost, srv.URL+"/approvals/"+id1+"/decide", strings.NewReader(`{"approved":true}`))
	reqCT.Header.Set("Authorization", "Bearer "+q.AuthToken)
	reqCT.Header.Set("Content-Type", "text/plain")
	respCT, err := http.DefaultClient.Do(reqCT)
	if err != nil {
		t.Fatalf("POST decide text/plain: %v", err)
	}
	_ = respCT.Body.Close()
	if respCT.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain, got %d", respCT.StatusCode)
	}

	// Cross-origin Origin must fail with 403
	reqOrig, _ := http.NewRequest(http.MethodPost, srv.URL+"/approvals/"+id1+"/decide", strings.NewReader(`{"approved":true}`))
	reqOrig.Header.Set("Authorization", "Bearer "+q.AuthToken)
	reqOrig.Header.Set("Content-Type", "application/json")
	reqOrig.Header.Set("Origin", "https://attacker.evil")
	respOrig, err := http.DefaultClient.Do(reqOrig)
	if err != nil {
		t.Fatalf("POST decide cross-origin: %v", err)
	}
	_ = respOrig.Body.Close()
	if respOrig.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin request, got %d", respOrig.StatusCode)
	}
}
