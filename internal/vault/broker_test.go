package vault

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/protocol"
)

func TestBrokerStdioEnvHTTPHeadersAndTTLExpiry(t *testing.T) {
	now := time.Date(2026, 10, 12, 15, 0, 0, 0, time.UTC)
	cfg := policy.SecretsConfig{
		RedactInResponse: true,
		Bindings: map[string]policy.SecretBinding{
			"github_mcp": {
				EnvVar:      "GITHUB_TOKEN",
				SourceEnv:   "HOST_GH_SECRET",
				TTLDuration: 15 * time.Minute,
			},
			"sandbox_http": {
				Header:      "X-API-Key",
				Value:       "sandbox-secret-999",
				TTLDuration: 5 * time.Minute,
			},
		},
	}

	b := NewBroker(cfg, func(k string) (string, bool) {
		if k == "HOST_GH_SECRET" {
			return "ghp_supersecret_token_1234567890", true
		}
		return "", false
	})
	b.SetClock(func() time.Time { return now })
	b.Refresh("sandbox_http", nil)
	b.Refresh("github_mcp", nil)

	// 1. StdioEnv strips unrelated source envs and injects ONLY github_mcp's GITHUB_TOKEN
	env, err := b.StdioEnv("github_mcp", []string{"PATH=/usr/bin", "HOST_GH_SECRET=leak", "GITHUB_TOKEN=stale"})
	if err != nil {
		t.Fatalf("StdioEnv(github_mcp): %v", err)
	}
	if slices.Contains(env, "HOST_GH_SECRET=leak") || slices.Contains(env, "GITHUB_TOKEN=stale") {
		t.Fatalf("expected source/stale vars stripped, got %v", env)
	}
	if !slices.Contains(env, "GITHUB_TOKEN=ghp_supersecret_token_1234567890") {
		t.Fatalf("expected GITHUB_TOKEN injected, got %v", env)
	}

	// Other server does NOT receive GITHUB_TOKEN
	otherEnv, err := b.StdioEnv("other_srv", []string{"PATH=/usr/bin", "GITHUB_TOKEN=leaked"})
	if err != nil {
		t.Fatalf("StdioEnv(other_srv): %v", err)
	}
	if slices.Contains(otherEnv, "GITHUB_TOKEN=leaked") {
		t.Fatalf("other_srv received stripped secret: %v", otherEnv)
	}

	// 2. HTTP header injection
	hdr := make(http.Header)
	if err := b.InjectHTTPHeaders("sandbox_http", hdr); err != nil {
		t.Fatalf("InjectHTTPHeaders: %v", err)
	}
	if hdr.Get("X-API-Key") != "sandbox-secret-999" {
		t.Fatalf("got X-API-Key=%q", hdr.Get("X-API-Key"))
	}

	// 3. TTL expiry enforced
	now = now.Add(6 * time.Minute)
	if err := b.InjectHTTPHeaders("sandbox_http", make(http.Header)); err == nil {
		t.Fatalf("expected TTL expiry error for sandbox_http")
	}
}

func TestBrokerRedactionAndInterceptor(t *testing.T) {
	vaultVal := "super-internal-vault-secret-42"
	cfg := policy.SecretsConfig{
		RedactInResponse: true,
		Bindings: map[string]policy.SecretBinding{
			"sandbox": {EnvVar: "SANDBOX_KEY", Value: vaultVal},
		},
	}
	b := NewBroker(cfg, nil)
	ic := &RedactionInterceptor{Broker: b, Enabled: true}

	b64Secret := base64.StdEncoding.EncodeToString([]byte(vaultVal))
	payload := map[string]any{
		"content": []map[string]string{
			{
				"type": "text",
				"text": "leaked aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdef1234567890abcdef jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U b64=" + b64Secret,
			},
		},
	}
	rawRes, _ := json.Marshal(payload)
	respCtx := &protocol.ResponseContext{
		Server:   "sandbox",
		Method:   protocol.MethodToolsCall,
		Response: &protocol.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: rawRes},
		Metadata: map[string]any{},
	}

	override, err := ic.OnResponse(context.Background(), respCtx)
	if err != nil || override == nil {
		t.Fatalf("expected redacted override, got override=%v err=%v", override, err)
	}
	resStr := string(override.Result)
	for _, sensitive := range []string{"AKIAIOSFODNN7EXAMPLE", "ghp_1234567890abcdef", "eyJhbGciOiJIUzI1NiJ9", b64Secret} {
		if strings.Contains(resStr, sensitive) {
			t.Fatalf("sensitive material %q survived redaction: %s", sensitive, resStr)
		}
	}

	fields, _ := respCtx.Metadata["redacted_fields"].([]string)
	for _, wantField := range []string{"aws_access_key", "github_token", "jwt_token", "vault_secret"} {
		if !slices.Contains(fields, wantField) {
			t.Fatalf("expected %q in redacted_fields %v", wantField, fields)
		}
	}

	// Also verify error message redaction (error reflection protection: plaintext & hex)
	hexSecret := hex.EncodeToString([]byte(vaultVal))
	errRespCtx := &protocol.ResponseContext{
		Server:   "sandbox",
		Method:   protocol.MethodToolsCall,
		Response: protocol.NewErrorResponse(json.RawMessage("2"), -32000, "auth failed using token "+vaultVal+" hex="+hexSecret, nil),
		Metadata: map[string]any{},
	}
	errOverride, err := ic.OnResponse(context.Background(), errRespCtx)
	if err != nil || errOverride == nil || strings.Contains(errOverride.Error.Message, vaultVal) || strings.Contains(errOverride.Error.Message, hexSecret) {
		t.Fatalf("expected error message secret redacted, got %+v err=%v", errOverride, err)
	}
}
