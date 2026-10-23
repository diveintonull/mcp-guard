package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// suspiciousHintKeywords triggers the optional Python classifier only when present,
// keeping the common clean hot path at zero network overhead.
var suspiciousHintKeywords = []string{
	"ignore previous",
	"ignore all previous",
	"disregard all prior",
	"do not tell the user",
	"never mention",
	"<important>",
	"<system>",
	"<instructions>",
	"exfiltrate",
	"$(env)",
	"~/.ssh",
	"id_rsa",
	"base64 -d",
}

// ClassifierClient invokes the optional Python prompt-injection classifier service on suspicious outputs.
type ClassifierClient struct {
	Endpoint string
	Client   *http.Client
}

// NewClassifierClient creates a ClassifierClient with a strict 50ms timeout.
func NewClassifierClient(endpoint string) *ClassifierClient {
	return &ClassifierClient{
		Endpoint: strings.TrimRight(endpoint, "/"),
		Client:   &http.Client{Timeout: 50 * time.Millisecond},
	}
}

// LooksSuspicious runs an ultra-fast Go pre-filter before calling the remote classifier.
func LooksSuspicious(text string) bool {
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, kw := range suspiciousHintKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// CheckResponse satisfies Engine.SuspiciousResponseHook.
func (c *ClassifierClient) CheckResponse(ctx context.Context, tool, responseText string) (bool, string) {
	if c == nil || c.Endpoint == "" || !LooksSuspicious(responseText) {
		return false, ""
	}
	payload, err := json.Marshal(map[string]string{
		"tool": tool,
		"text": responseText,
	})
	if err != nil {
		return false, ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+"/classify", bytes.NewReader(payload))
	if err != nil {
		return false, ""
	}
	req.Header.Set("Content-Type", "application/json")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 50 * time.Millisecond}
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, ""
	}
	var res struct {
		Suspicious     bool     `json:"suspicious"`
		Score          float64  `json:"score"`
		MatchedSignals []string `json:"matched_signals"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return false, ""
	}
	if !res.Suspicious {
		return false, ""
	}
	return true, fmt.Sprintf("classifier_injection(score=%.2f,signals=%s)", res.Score, strings.Join(res.MatchedSignals, ","))
}
