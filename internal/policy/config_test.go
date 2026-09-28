package policy

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLoadExamplePolicy(t *testing.T) {
	cfg, err := LoadConfig(filepath.Join("..", "..", "configs", "policy.example.yaml"))
	if err != nil {
		t.Fatalf("LoadConfig(policy.example.yaml): %v", err)
	}
	if cfg.Defaults.OnUnknownTool != ActionDeny {
		t.Errorf("OnUnknownTool = %q, want deny", cfg.Defaults.OnUnknownTool)
	}
	if cfg.Defaults.HITLTimeoutDuration != 60*time.Second {
		t.Errorf("HITLTimeoutDuration = %v, want 60s", cfg.Defaults.HITLTimeoutDuration)
	}
	if cfg.Tools["fetch_url"].TrustLevel != TrustUntrusted {
		t.Errorf("fetch_url trust_level = %q, want untrusted", cfg.Tools["fetch_url"].TrustLevel)
	}
	if cfg.Tools["http_post"].OnTainted != ActionHITL {
		t.Errorf("http_post on_tainted = %q, want hitl", cfg.Tools["http_post"].OnTainted)
	}
	if len(cfg.Tools["shell_exec"].CompiledDenyPatterns()) != 3 {
		t.Errorf("expected 3 compiled deny patterns for shell_exec, got %d", len(cfg.Tools["shell_exec"].CompiledDenyPatterns()))
	}
	if !cfg.Secrets.RedactInResponse {
		t.Errorf("expected secrets.redact_in_response = true")
	}
	gh, ok := cfg.Secrets.Bindings["github_mcp"]
	if !ok || gh.EnvVar != "GITHUB_TOKEN" || gh.TTLDuration != 15*time.Minute {
		t.Errorf("unexpected github_mcp binding: %+v", gh)
	}
}

func TestParseConfigDefaultsAndValidation(t *testing.T) {
	minimal, err := ParseConfig([]byte(`
version: "1"
tools:
  echo:
    action: allow
`))
	if err != nil {
		t.Fatalf("ParseConfig minimal: %v", err)
	}
	if minimal.Defaults.OnUnknownTool != ActionAllow {
		t.Errorf("expected default OnUnknownTool=allow for minimal policy, got %q", minimal.Defaults.OnUnknownTool)
	}
	if minimal.Defaults.HITLTimeoutDuration != 60*time.Second {
		t.Errorf("expected default HITLTimeoutDuration=60s, got %v", minimal.Defaults.HITLTimeoutDuration)
	}

	invalidCases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid action",
			yaml: "tools:\n  a:\n    action: explode\n",
		},
		{
			name: "invalid trust level",
			yaml: "tools:\n  a:\n    trust_level: maybe\n",
		},
		{
			name: "invalid regex",
			yaml: "tools:\n  a:\n    deny_patterns: ['[unclosed']\n",
		},
		{
			name: "invalid ttl",
			yaml: "secrets:\n  bindings:\n    srv:\n      ttl: notaduration\n",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
