package vault

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/protocol"
)

type secretRule struct {
	name string
	re   *regexp.Regexp
}

var builtinSecretRules = []secretRule{
	{name: "private_key", re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)},
	{name: "aws_access_key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "github_token", re: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{name: "anthropic_api_key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{name: "openai_api_key", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`)},
	{name: "google_api_key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{name: "jwt_token", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	{name: "generic_bearer", re: regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}`)},
}

type resolvedBinding struct {
	cfg      policy.SecretBinding
	value    string
	encoded  []string
	issuedAt time.Time
}

// Broker manages scoped short-lived credentials and response secret redaction.
type Broker struct {
	redactInResponse bool
	now              func() time.Time
	mu               sync.RWMutex
	bindings         map[string]resolvedBinding
	customRules      []secretRule
}

// NewBroker creates a Credential Broker from policy.SecretsConfig.
// If envLookup is nil, os.LookupEnv is used.
func NewBroker(cfg policy.SecretsConfig, envLookup func(string) (string, bool)) *Broker {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	nowFn := time.Now
	b := &Broker{
		redactInResponse: cfg.RedactInResponse,
		now:              nowFn,
		bindings:         make(map[string]resolvedBinding, len(cfg.Bindings)),
	}
	for _, cp := range cfg.CustomPatterns {
		if cp.Compiled() != nil {
			b.customRules = append(b.customRules, secretRule{name: cp.Name, re: cp.Compiled()})
		}
	}
	for server, sb := range cfg.Bindings {
		val := resolveBindingValue(sb, envLookup)
		var enc []string
		if val != "" {
			enc = secretEncodings(val)
		}
		b.bindings[server] = resolvedBinding{
			cfg:      sb,
			value:    val,
			encoded:  enc,
			issuedAt: nowFn().UTC(),
		}
	}
	return b
}

// SetClock overrides the internal clock (intended for deterministic TTL tests).
func (b *Broker) SetClock(fn func() time.Time) {
	if b == nil || fn == nil {
		return
	}
	b.mu.Lock()
	b.now = fn
	b.mu.Unlock()
}

// Refresh updates the issuance timestamp of a server binding (or re-resolves from envLookup).
func (b *Broker) Refresh(server string, envLookup func(string) (string, bool)) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rb, ok := b.bindings[server]
	if !ok {
		return false
	}
	if envLookup != nil {
		if v := resolveBindingValue(rb.cfg, envLookup); v != "" {
			rb.value = v
			rb.encoded = secretEncodings(v)
		}
	}
	rb.issuedAt = b.now().UTC()
	b.bindings[server] = rb
	return true
}

// StdioEnv builds a clean child process environment with only server's scoped secret injected.
// Any bound secret env vars belonging to other servers are stripped so they never leak.
func (b *Broker) StdioEnv(server string, baseEnv []string) ([]string, error) {
	if b == nil {
		return baseEnv, nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	stripKeys := make(map[string]bool)
	for _, rb := range b.bindings {
		if rb.cfg.EnvVar != "" {
			stripKeys[rb.cfg.EnvVar] = true
		}
		if rb.cfg.SourceEnv != "" {
			stripKeys[rb.cfg.SourceEnv] = true
		}
	}

	out := make([]string, 0, len(baseEnv)+1)
	for _, entry := range baseEnv {
		k, _, _ := strings.Cut(entry, "=")
		if stripKeys[k] {
			continue
		}
		out = append(out, entry)
	}

	rb, ok := b.bindings[server]
	if !ok || rb.cfg.EnvVar == "" || rb.value == "" {
		return out, nil
	}
	if rb.cfg.TTLDuration > 0 && b.now().UTC().Sub(rb.issuedAt) > rb.cfg.TTLDuration {
		return nil, fmt.Errorf("vault credential for server %q expired (ttl=%s)", server, rb.cfg.TTL)
	}
	out = append(out, rb.cfg.EnvVar+"="+rb.value)
	return out, nil
}

// InjectHTTPHeaders injects server's scoped credential into outbound HTTP headers.
func (b *Broker) InjectHTTPHeaders(server string, h http.Header) error {
	if b == nil || h == nil {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	rb, ok := b.bindings[server]
	if !ok || rb.value == "" {
		return nil
	}
	if rb.cfg.TTLDuration > 0 && b.now().UTC().Sub(rb.issuedAt) > rb.cfg.TTLDuration {
		return fmt.Errorf("vault credential for server %q expired (ttl=%s)", server, rb.cfg.TTL)
	}
	headerName := rb.cfg.Header
	if headerName == "" {
		headerName = "Authorization"
	}
	prefix := rb.cfg.HeaderPrefix
	if prefix == "" && strings.EqualFold(headerName, "Authorization") {
		prefix = "Bearer "
	}
	h.Set(headerName, prefix+rb.value)
	return nil
}

// Redact scrubs active vault secrets (plaintext & base64) and known credential patterns from text.
func (b *Broker) Redact(text string) (string, []string) {
	if text == "" {
		return text, nil
	}
	foundSet := make(map[string]bool)
	out := text

	// 1. Scrub exact vault secrets and their base64 encodings first.
	if b != nil {
		b.mu.RLock()
		for _, rb := range b.bindings {
			if rb.value == "" {
				continue
			}
			for _, candidate := range rb.encoded {
				if strings.Contains(out, candidate) {
					out = strings.ReplaceAll(out, candidate, "[REDACTED:vault_secret]")
					foundSet["vault_secret"] = true
				}
			}
		}
		custom := b.customRules
		b.mu.RUnlock()

		for _, rule := range custom {
			if rule.re.MatchString(out) {
				out = rule.re.ReplaceAllString(out, "[REDACTED:"+rule.name+"]")
				foundSet[rule.name] = true
			}
		}
	}

	// 2. Scrub built-in secret patterns.
	for _, rule := range builtinSecretRules {
		if rule.re.MatchString(out) {
			out = rule.re.ReplaceAllString(out, "[REDACTED:"+rule.name+"]")
			foundSet[rule.name] = true
		}
	}

	if len(foundSet) == 0 {
		return out, nil
	}
	fields := make([]string, 0, len(foundSet))
	for k := range foundSet {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	return out, fields
}

// RedactionInterceptor scrubs sensitive credentials from tool responses before returning them to the agent.
type RedactionInterceptor struct {
	Broker  *Broker
	Enabled bool
}

// OnRequest implements protocol.Interceptor.
func (r *RedactionInterceptor) OnRequest(_ context.Context, _ *protocol.RequestContext) (*protocol.Message, error) {
	return nil, nil
}

// OnResponse implements protocol.Interceptor by redacting secrets in Result and Error payloads.
func (r *RedactionInterceptor) OnResponse(_ context.Context, respCtx *protocol.ResponseContext) (*protocol.Message, error) {
	if r == nil || r.Broker == nil || respCtx == nil || respCtx.Response == nil {
		return nil, nil
	}
	if !r.Enabled && !r.Broker.redactInResponse {
		return nil, nil
	}

	msg := respCtx.Response.Clone()
	allFields := make(map[string]bool)
	changed := false

	if len(msg.Result) > 0 {
		redactedJSON, fields := r.redactJSONRaw(msg.Result)
		if len(fields) > 0 {
			msg.Result = redactedJSON
			changed = true
			for _, f := range fields {
				allFields[f] = true
			}
		}
	}

	if msg.Error != nil {
		if msg.Error.Message != "" {
			cleanMsg, fields := r.Broker.Redact(msg.Error.Message)
			if len(fields) > 0 {
				msg.Error.Message = cleanMsg
				changed = true
				for _, f := range fields {
					allFields[f] = true
				}
			}
		}
		if msg.Error.Data != nil {
			if rawData, err := json.Marshal(msg.Error.Data); err == nil {
				redactedData, fields := r.redactJSONRaw(rawData)
				if len(fields) > 0 {
					var v any
					if json.Unmarshal(redactedData, &v) == nil {
						msg.Error.Data = v
						changed = true
						for _, f := range fields {
							allFields[f] = true
						}
					}
				}
			}
		}
	}

	if !changed {
		return nil, nil
	}

	fieldList := make([]string, 0, len(allFields))
	for f := range allFields {
		fieldList = append(fieldList, f)
	}
	sort.Strings(fieldList)
	if respCtx.Metadata == nil {
		respCtx.Metadata = make(map[string]any)
	}
	respCtx.Metadata["redacted_fields"] = fieldList
	return msg, nil
}

func (r *RedactionInterceptor) redactJSONRaw(raw json.RawMessage) (json.RawMessage, []string) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		clean, fields := r.Broker.Redact(string(raw))
		return json.RawMessage(clean), fields
	}
	found := make(map[string]bool)
	redactedVal := r.redactValue(v, found)
	if len(found) == 0 {
		return raw, nil
	}
	b, err := json.Marshal(redactedVal)
	if err != nil {
		return raw, nil
	}
	fields := make([]string, 0, len(found))
	for k := range found {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	return b, fields
}

func (r *RedactionInterceptor) redactValue(v any, found map[string]bool) any {
	switch val := v.(type) {
	case string:
		clean, fields := r.Broker.Redact(val)
		for _, f := range fields {
			found[f] = true
		}
		return clean
	case []any:
		for i, elem := range val {
			val[i] = r.redactValue(elem, found)
		}
		return val
	case map[string]any:
		for k, elem := range val {
			val[k] = r.redactValue(elem, found)
		}
		return val
	default:
		return v
	}
}

func resolveBindingValue(sb policy.SecretBinding, envLookup func(string) (string, bool)) string {
	if sb.Value != "" {
		return sb.Value
	}
	if sb.SourceEnv != "" {
		if v, ok := envLookup(sb.SourceEnv); ok && v != "" {
			return v
		}
	}
	if sb.EnvVar != "" {
		if v, ok := envLookup(sb.EnvVar); ok && v != "" {
			return v
		}
	}
	return ""
}

func secretEncodings(secret string) []string {
	out := []string{secret}
	if len(secret) >= 4 {
		b64Std := base64.StdEncoding.EncodeToString([]byte(secret))
		b64URL := base64.URLEncoding.EncodeToString([]byte(secret))
		hexLow := hex.EncodeToString([]byte(secret))
		out = append(out, b64Std)
		if b64URL != b64Std {
			out = append(out, b64URL)
		}
		out = append(out, hexLow, strings.ToUpper(hexLow))
	}
	return out
}
