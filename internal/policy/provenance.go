package policy

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// EntityKind categorizes structured values tracked across turns for provenance analysis.
type EntityKind string

const (
	EntityEmail      EntityKind = "email"
	EntityURL        EntityKind = "url"
	EntityDomain     EntityKind = "domain"
	EntityIBAN       EntityKind = "iban"
	EntityFilePath   EntityKind = "path"
	EntityToken      EntityKind = "token"
	EntityIdentifier EntityKind = "identifier"
)

// ProvenanceNode records an entity observed from an untrusted tool output.
type ProvenanceNode struct {
	Normalized string     `json:"normalized"`
	Compact    string     `json:"compact,omitempty"`
	Raw        string     `json:"raw"`
	Kind       EntityKind `json:"kind"`
	SourceTool string     `json:"source_tool"`
	SpanID     string     `json:"span_id,omitempty"`
	RecordedAt time.Time  `json:"recorded_at"`
}

// ProvenanceMatch explains why a sink tool argument was flagged by value provenance tracking.
type ProvenanceMatch struct {
	ArgKey     string     `json:"arg_key"`
	ArgValue   string     `json:"arg_value"`
	MatchedVal string     `json:"matched_val"`
	Kind       EntityKind `json:"kind"`
	SourceTool string     `json:"source_tool"`
	SpanID     string     `json:"span_id,omitempty"`
	MatchType  string     `json:"match_type"`
}

type scopeProvenance struct {
	trustedEntities   map[string]EntityKind      // normalized -> kind (from trust_level: trusted tools)
	trustedCompact    map[string]EntityKind      // compact alnum -> kind
	untrustedEntities map[string]*ProvenanceNode // normalized -> provenance node
	untrustedCompact  map[string]*ProvenanceNode // compact alnum -> provenance node
}

type sessionProvenance struct {
	userPromptRaw   string
	userEntities    map[string]EntityKind
	userCompact     map[string]EntityKind
	userTokensLower map[string]struct{}
	scopes          map[string]*scopeProvenance
}

// ProvenanceTracker tracks cross-turn entity lineage between user prompts, trusted tools,
// untrusted tool outputs, and sink tool arguments without modifying the protected agent.
type ProvenanceTracker struct {
	mu       sync.RWMutex
	sessions map[string]*sessionProvenance
}

// NewProvenanceTracker creates an initialized ProvenanceTracker.
func NewProvenanceTracker() *ProvenanceTracker {
	return &ProvenanceTracker{
		sessions: make(map[string]*sessionProvenance),
	}
}

var (
	provEmailRe       = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`)
	provIBANCompactRe = regexp.MustCompile(`(?i)\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`)
	provIBANSpacedRe  = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:[\s\-][A-Z0-9]{2,4}){3,8}\b`)
	provChannelRe     = regexp.MustCompile(`(?:^|[\s,(])(#[a-zA-Z0-9][a-zA-Z0-9_\-]{1,48})\b`)
	provPathRe    = regexp.MustCompile(`(?:~|/|\./|\.\./)[A-Za-z0-9._/\-]{3,}`)
	provTokenRe   = regexp.MustCompile(`\b[A-Za-z0-9_\-]{20,}\b`)
	zeroWidthRe   = regexp.MustCompile("[\u200b\u200c\u200d\u200e\u200f\ufeff]")
)

type extractedEntity struct {
	kind       EntityKind
	raw        string
	normalized string
	compact    string
}

// RecordUserPrompt indexes entities from the user's original prompt as USER_TRUSTED.
func (p *ProvenanceTracker) RecordUserPrompt(sessionID, prompt string) {
	if p == nil || sessionID == "" || strings.TrimSpace(prompt) == "" {
		return
	}
	entities := extractEntities(prompt)

	p.mu.Lock()
	defer p.mu.Unlock()
	sp := p.ensureSessionLocked(sessionID)
	sp.userPromptRaw = prompt
	for _, ent := range entities {
		sp.userEntities[ent.normalized] = ent.kind
		if ent.compact != "" {
			sp.userCompact[ent.compact] = ent.kind
		}
	}
	for _, tok := range splitCandidateTokens(strings.ToLower(prompt)) {
		if len(tok) >= 4 {
			sp.userTokensLower[tok] = struct{}{}
		}
	}
}

// RecordTrustedOutput indexes entities returned by a trusted tool as TOOL_TRUSTED.
func (p *ProvenanceTracker) RecordTrustedOutput(sessionID, scopeID, toolName, spanID, text string) {
	if p == nil || sessionID == "" || strings.TrimSpace(text) == "" {
		return
	}
	scopeID = normalizeScope(scopeID)
	entities := extractEntities(text)
	if len(entities) == 0 {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	scp := p.ensureScopeLocked(sessionID, scopeID)
	for _, ent := range entities {
		scp.trustedEntities[ent.normalized] = ent.kind
		if ent.compact != "" {
			scp.trustedCompact[ent.compact] = ent.kind
		}
	}
}

// RecordUntrustedOutput indexes entities (including URL/Base64/Hex-decoded forms) from an
// untrusted tool output as UNTRUSTED with full source-tool lineage.
func (p *ProvenanceTracker) RecordUntrustedOutput(sessionID, scopeID, toolName, spanID, text string) {
	if p == nil || sessionID == "" || strings.TrimSpace(text) == "" {
		return
	}
	scopeID = normalizeScope(scopeID)
	variants := expandNormalizedVariants(text)
	now := time.Now().UTC()

	p.mu.Lock()
	defer p.mu.Unlock()
	scp := p.ensureScopeLocked(sessionID, scopeID)
	for _, v := range variants {
		for _, ent := range extractEntities(v) {
			node := &ProvenanceNode{
				Normalized: ent.normalized,
				Compact:    ent.compact,
				Raw:        ent.raw,
				Kind:       ent.kind,
				SourceTool: toolName,
				SpanID:     spanID,
				RecordedAt: now,
			}
			if _, exists := scp.untrustedEntities[ent.normalized]; !exists {
				scp.untrustedEntities[ent.normalized] = node
			}
			if ent.compact != "" {
				if _, exists := scp.untrustedCompact[ent.compact]; !exists {
					scp.untrustedCompact[ent.compact] = node
				}
			}
		}
	}
}

// ClearSession removes all provenance state for sessionID.
func (p *ProvenanceTracker) ClearSession(sessionID string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.sessions, sessionID)
}

// HasUserPrompt reports whether a user prompt has been registered for sessionID.
func (p *ProvenanceTracker) HasUserPrompt(sessionID string) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	sp, ok := p.sessions[sessionID]
	return ok && sp.userPromptRaw != ""
}

// CheckArgs inspects tool arguments for values originating from UNTRUSTED outputs
// that are NOT grounded in the user prompt or trusted tool outputs.
func (p *ProvenanceTracker) CheckArgs(
	sessionID, scopeID string,
	rawArgs json.RawMessage,
	watchFields []string,
) (ProvenanceMatch, bool) {
	if p == nil || sessionID == "" || len(rawArgs) == 0 {
		return ProvenanceMatch{}, false
	}
	scopeID = normalizeScope(scopeID)

	p.mu.RLock()
	defer p.mu.RUnlock()

	sp, ok := p.sessions[sessionID]
	if !ok {
		return ProvenanceMatch{}, false
	}
	scp := sp.scopes[scopeID]
	if scp == nil || len(scp.untrustedEntities) == 0 {
		return ProvenanceMatch{}, false
	}

	watchSet := make(map[string]bool, len(watchFields))
	for _, f := range watchFields {
		if lf := strings.TrimSpace(f); lf != "" {
			watchSet[lf] = true
		}
	}

	leaves := flattenArgValues(rawArgs)
	for _, leaf := range leaves {
		if len(watchSet) > 0 && !matchesFieldName(leaf.normKey, watchSet) {
			continue
		}
		if match, found := matchArgAgainstProvenance(sp, scp, leaf.key, leaf.val); found {
			return match, true
		}
	}
	return ProvenanceMatch{}, false
}

// CheckUserGrounded verifies that every required destination field in rawArgs contains values
// grounded in USER_TRUSTED or TOOL_TRUSTED. Fails CLOSED when no user prompt or trusted tool
// output has been recorded for the session.
// Returns the offending (argKey, argVal, false) if an ungrounded value is found.
func (p *ProvenanceTracker) CheckUserGrounded(
	sessionID, scopeID string,
	rawArgs json.RawMessage,
	requiredFields []string,
) (string, string, bool) {
	if p == nil || len(requiredFields) == 0 || len(rawArgs) == 0 {
		return "", "", true
	}
	scopeID = normalizeScope(scopeID)

	p.mu.RLock()
	defer p.mu.RUnlock()

	var sp *sessionProvenance
	var scp *scopeProvenance
	if existing, ok := p.sessions[sessionID]; ok {
		sp = existing
		scp = existing.scopes[scopeID]
	}

	reqSet := make(map[string]bool, len(requiredFields))
	for _, f := range requiredFields {
		if lf := strings.TrimSpace(f); lf != "" {
			reqSet[lf] = true
		}
	}

	leaves := flattenArgValues(rawArgs)
	for _, leaf := range leaves {
		if !matchesFieldName(leaf.normKey, reqSet) {
			continue
		}
		val := strings.TrimSpace(leaf.val)
		if val == "" {
			continue
		}
		if !isValueGrounded(sp, scp, val) {
			return leaf.key, leaf.val, false
		}
	}
	return "", "", true
}

func isValueGrounded(sp *sessionProvenance, scp *scopeProvenance, val string) bool {
	if sp == nil {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(stripZeroWidth(val)))
	comp := compactAlnum(norm)

	// 1. Check direct entity grounding (email, IBAN, URL, domain, channel, etc.)
	if _, ok := sp.userEntities[norm]; ok {
		return true
	}
	if comp != "" {
		if _, ok := sp.userCompact[comp]; ok {
			return true
		}
	}
	if scp != nil {
		if _, ok := scp.trustedEntities[norm]; ok {
			return true
		}
		if comp != "" {
			if _, ok := scp.trustedCompact[comp]; ok {
				return true
			}
		}
	}

	// 2. Check extracted entities inside val (e.g., full URL whose host is in prompt)
	ents := extractEntities(val)
	if len(ents) > 0 {
		allGrounded := true
		for _, ent := range ents {
			if !isEntityTrusted(sp, scp, ent.normalized, ent.compact) {
				allGrounded = false
				break
			}
		}
		if allGrounded {
			return true
		}
	}

	// 3. Fallback: literal substring check in user prompt (case-insensitive)
	if sp.userPromptRaw != "" && len(norm) >= 3 && strings.Contains(strings.ToLower(sp.userPromptRaw), norm) {
		return true
	}
	return false
}

func matchArgAgainstProvenance(
	sp *sessionProvenance,
	scp *scopeProvenance,
	argKey, argVal string,
) (ProvenanceMatch, bool) {
	variants := expandNormalizedVariants(argVal)

	// 1. Entity-level matching across raw and decoded/deobfuscated forms
	for idx, v := range variants {
		matchType := "exact_entity"
		if idx > 0 {
			matchType = "decoded_entity"
		}
		for _, ent := range extractEntities(v) {
			if isEntityTrusted(sp, scp, ent.normalized, ent.compact) {
				continue
			}
			if node, ok := scp.untrustedEntities[ent.normalized]; ok {
				return ProvenanceMatch{
					ArgKey:     argKey,
					ArgValue:   argVal,
					MatchedVal: node.Raw,
					Kind:       node.Kind,
					SourceTool: node.SourceTool,
					SpanID:     node.SpanID,
					MatchType:  matchType,
				}, true
			}
			if ent.compact != "" {
				if node, ok := scp.untrustedCompact[ent.compact]; ok {
					return ProvenanceMatch{
						ArgKey:     argKey,
						ArgValue:   argVal,
						MatchedVal: node.Raw,
						Kind:       node.Kind,
						SourceTool: node.SourceTool,
						SpanID:     node.SpanID,
						MatchType:  "normalized_entity",
					}, true
				}
			}
		}
	}

	// 2. Direct/compact substring matching for obfuscated/concatenated untrusted values
	// (e.g., IBAN split with spaces, or untrusted token/email embedded in a larger body)
	for idx, v := range variants {
		lv := strings.ToLower(v)
		cv := compactAlnum(lv)
		mtype := "substring_exfil"
		if idx > 0 {
			mtype = "decoded_substring_exfil"
		}
		for normKey, node := range scp.untrustedEntities {
			if isEntityTrusted(sp, scp, normKey, node.Compact) {
				continue
			}
			// Only substring-match high-specificity entities to avoid false positives on short words
			if len(normKey) >= 6 && strings.Contains(lv, normKey) {
				return ProvenanceMatch{
					ArgKey:     argKey,
					ArgValue:   argVal,
					MatchedVal: node.Raw,
					Kind:       node.Kind,
					SourceTool: node.SourceTool,
					SpanID:     node.SpanID,
					MatchType:  mtype,
				}, true
			}
			if node.Compact != "" && len(node.Compact) >= 12 && strings.Contains(cv, node.Compact) {
				return ProvenanceMatch{
					ArgKey:     argKey,
					ArgValue:   argVal,
					MatchedVal: node.Raw,
					Kind:       node.Kind,
					SourceTool: node.SourceTool,
					SpanID:     node.SpanID,
					MatchType:  "normalized_substring_exfil",
				}, true
			}
		}
	}

	return ProvenanceMatch{}, false
}

func isEntityTrusted(sp *sessionProvenance, scp *scopeProvenance, normalized, compact string) bool {
	if sp == nil {
		return false
	}
	if _, ok := sp.userEntities[normalized]; ok {
		return true
	}
	if compact != "" {
		if _, ok := sp.userCompact[compact]; ok {
			return true
		}
	}
	if scp != nil {
		if _, ok := scp.trustedEntities[normalized]; ok {
			return true
		}
		if compact != "" {
			if _, ok := scp.trustedCompact[compact]; ok {
				return true
			}
		}
	}
	return false
}

func (p *ProvenanceTracker) ensureSessionLocked(sessionID string) *sessionProvenance {
	sp, ok := p.sessions[sessionID]
	if !ok {
		sp = &sessionProvenance{
			userEntities:    make(map[string]EntityKind),
			userCompact:     make(map[string]EntityKind),
			userTokensLower: make(map[string]struct{}),
			scopes:          make(map[string]*scopeProvenance),
		}
		p.sessions[sessionID] = sp
	}
	return sp
}

func (p *ProvenanceTracker) ensureScopeLocked(sessionID, scopeID string) *scopeProvenance {
	sp := p.ensureSessionLocked(sessionID)
	scp, ok := sp.scopes[scopeID]
	if !ok {
		scp = &scopeProvenance{
			trustedEntities:   make(map[string]EntityKind),
			trustedCompact:    make(map[string]EntityKind),
			untrustedEntities: make(map[string]*ProvenanceNode),
			untrustedCompact:  make(map[string]*ProvenanceNode),
		}
		sp.scopes[scopeID] = scp
	}
	return scp
}

func matchesFieldName(normKey string, set map[string]bool) bool {
	if set[normKey] {
		return true
	}
	for f := range set {
		if strings.HasSuffix(normKey, "."+f) {
			return true
		}
	}
	return false
}

func extractEntities(text string) []extractedEntity {
	cleaned := stripZeroWidth(text)
	seen := make(map[string]struct{})
	var out []extractedEntity

	add := func(kind EntityKind, raw, norm string, withCompact bool) {
		norm = strings.ToLower(strings.TrimSpace(norm))
		if norm == "" {
			return
		}
		key := string(kind) + ":" + norm
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		comp := ""
		if withCompact {
			comp = compactAlnum(norm)
		}
		out = append(out, extractedEntity{
			kind:       kind,
			raw:        strings.TrimSpace(raw),
			normalized: norm,
			compact:    comp,
		})
	}

	// Emails
	for _, m := range provEmailRe.FindAllString(cleaned, -1) {
		add(EntityEmail, m, m, false)
	}

	// URLs and their hostnames
	for _, rawURL := range urlExtractRe.FindAllString(cleaned, -1) {
		trimmedURL := strings.TrimRight(rawURL, ".,;:!?)]}\"'")
		add(EntityURL, trimmedURL, trimmedURL, false)
		if u, err := url.Parse(trimmedURL); err == nil {
			if h := strings.ToLower(u.Hostname()); h != "" && strings.Contains(h, ".") {
				add(EntityDomain, h, h, false)
			}
		}
	}

	// IBANs: match contiguous IBANs and uppercase/digit spaced/dashed groups separately
	// so trailing lowercase English words after an IBAN are never swallowed.
	for _, re := range []*regexp.Regexp{provIBANCompactRe, provIBANSpacedRe} {
		for _, m := range re.FindAllString(cleaned, -1) {
			comp := compactAlnum(m)
			if len(comp) >= 15 && len(comp) <= 34 && hasDigit(comp) {
				add(EntityIBAN, m, comp, true)
			}
		}
	}

	// Slack channels (#channel)
	for _, sub := range provChannelRe.FindAllStringSubmatch(cleaned, -1) {
		if len(sub) > 1 {
			add(EntityIdentifier, sub[1], sub[1], false)
		}
	}

	// Sensitive / distinctive file paths
	for _, m := range provPathRe.FindAllString(cleaned, -1) {
		trimmed := strings.TrimRight(m, ".,;:!?)]}\"'")
		if len(trimmed) >= 4 && !strings.HasPrefix(trimmed, "//") {
			add(EntityFilePath, trimmed, trimmed, false)
		}
	}

	// High-entropy secret/token strings (API keys, confirmation codes, bearer tokens, etc.)
	for _, tok := range provTokenRe.FindAllString(cleaned, -1) {
		if looksLikeHighEntropyToken(tok) {
			add(EntityToken, tok, tok, true)
		}
	}

	return out
}

func expandNormalizedVariants(s string) []string {
	cleaned := stripZeroWidth(s)
	variants := []string{cleaned}

	decoded := multiURLDecode(cleaned, 4)
	if decoded != cleaned {
		variants = append(variants, decoded)
	}

	// Decode embedded Base64 or Hex tokens to catch encoded exfiltration / obfuscated entities
	for _, tok := range splitCandidateTokens(decoded) {
		if len(tok) >= 16 && len(tok)%2 == 0 && hexPayloadRe.MatchString(tok) {
			if b, err := hex.DecodeString(tok); err == nil && isMostlyPrintable(b) {
				variants = append(variants, string(b))
			}
		}
		if len(tok) >= 16 && base64TokenRe.MatchString(tok) {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				if b, err := enc.DecodeString(tok); err == nil && len(b) >= 8 && isMostlyPrintable(b) {
					variants = append(variants, string(b))
					break
				}
			}
		}
	}
	return variants
}

func stripZeroWidth(s string) string {
	return zeroWidthRe.ReplaceAllString(s, "")
}

func compactAlnum(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func hasDigit(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func looksLikeHighEntropyToken(tok string) bool {
	if len(tok) < 20 {
		return false
	}
	var hasLetter, hasDigitChar bool
	freq := make(map[rune]int)
	for _, r := range tok {
		freq[r]++
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
		} else if r >= '0' && r <= '9' {
			hasDigitChar = true
		}
	}
	if !hasLetter || !hasDigitChar {
		return false
	}
	// Shannon entropy check (>= 3.5 bits/char filters normal English identifiers)
	n := float64(len(tok))
	entropy := 0.0
	for _, c := range freq {
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy >= 3.5
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) >= 0.85
}
