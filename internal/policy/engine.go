package policy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/diveintonull/mcp-guard/internal/lockfile"
	"github.com/diveintonull/mcp-guard/internal/protocol"
)

// ErrHITLTimeout is returned by an Approver when human confirmation times out.
var ErrHITLTimeout = errors.New("hitl approval timed out")

// Decision captures the policy evaluation result for a single tool invocation.
type Decision struct {
	Action     Action           `json:"action"`
	Rule       string           `json:"rule"`
	Reason     string           `json:"reason,omitempty"`
	Taint      TaintLevel       `json:"taint"`
	Provenance *ProvenanceMatch `json:"provenance,omitempty"`
}

// ApprovalRequest is submitted to an Approver when a rule triggers ActionHITL.
type ApprovalRequest struct {
	ID        string          `json:"id"`
	SessionID string          `json:"session_id"`
	Server    string          `json:"server"`
	Tool      string          `json:"tool"`
	Args      json.RawMessage `json:"args"`
	Taint     TaintLevel      `json:"taint"`
	Rule      string          `json:"rule"`
	Reason    string          `json:"reason"`
	CreatedAt time.Time       `json:"created_at"`
}

// ApprovalDecision is returned by an Approver.
type ApprovalDecision struct {
	Approved  bool      `json:"approved"`
	By        string    `json:"by,omitempty"`
	Comment   string    `json:"comment,omitempty"`
	DecidedAt time.Time `json:"decided_at"`
}

// Approver resolves human-in-the-loop confirmation requests.
type Approver interface {
	RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error)
}

// Engine evaluates MCP tool calls against declarative PolicyConfig, TaintTracker,
// cross-turn ProvenanceTracker, and temporal SequenceTracker state.
type Engine struct {
	Config                 *PolicyConfig
	liveCfg                atomic.Pointer[PolicyConfig]
	Taint                  *TaintTracker
	Provenance             *ProvenanceTracker
	Sequence               *SequenceTracker
	Approver               Approver
	SuspiciousResponseHook func(ctx context.Context, tool, responseText string) (bool, string)
}

// NewEngine constructs a fully initialized Engine with taint, provenance, and sequence trackers.
func NewEngine(cfg *PolicyConfig) *Engine {
	e := &Engine{
		Config:     cfg,
		Taint:      NewTaintTracker(),
		Provenance: NewProvenanceTracker(),
		Sequence:   NewSequenceTracker(),
	}
	if cfg != nil {
		e.liveCfg.Store(cfg)
	}
	return e
}

// ConfigSnapshot returns the currently active PolicyConfig without taking any locks.
func (e *Engine) ConfigSnapshot() *PolicyConfig {
	if e == nil {
		return nil
	}
	if p := e.liveCfg.Load(); p != nil {
		return p
	}
	return e.Config
}

// ReloadConfig atomically swaps the active PolicyConfig with zero lock contention.
func (e *Engine) ReloadConfig(cfg *PolicyConfig) {
	if e == nil || cfg == nil {
		return
	}
	e.liveCfg.Store(cfg)
}

// ClearSession wipes all taint, provenance, and temporal sequence state for sessionID.
func (e *Engine) ClearSession(sessionID string) {
	if e == nil {
		return
	}
	if e.Taint != nil {
		e.Taint.ClearSession(sessionID)
	}
	if e.Provenance != nil {
		e.Provenance.ClearSession(sessionID)
	}
	if e.Sequence != nil {
		e.Sequence.ClearSession(sessionID)
	}
}

// RecordUserPrompt registers the user's original prompt as USER_TRUSTED for provenance checks.
func (e *Engine) RecordUserPrompt(sessionID, prompt string) {
	if e == nil || e.Provenance == nil {
		return
	}
	e.Provenance.RecordUserPrompt(sessionID, prompt)
}

// ObserveResponse updates taint watermarks, cross-turn provenance lineage, and temporal call
// history after a tool execution completes. Used identically by PolicyInterceptor and policy-server.
func (e *Engine) ObserveResponse(
	ctx context.Context,
	sessionID, scopeID, toolName, spanID string,
	rawArgs json.RawMessage,
	responseText string,
) TaintLevel {
	if e == nil {
		return TaintClean
	}
	scopeID = normalizeScope(scopeID)
	if e.Sequence != nil && toolName != "" {
		flat := flattenArgValues(rawArgs)
		vals := make([]string, 0, len(flat))
		for _, f := range flat {
			vals = append(vals, f.val)
		}
		e.Sequence.RecordCall(sessionID, scopeID, toolName, string(rawArgs), vals)
	}

	cfg := e.ConfigSnapshot()
	isolated := cfg != nil && cfg.IsScopeIsolated(scopeID)
	if cfg != nil {
		if tp, ok := cfg.Tools[toolName]; ok {
			if tp.TrustLevel == TrustUntrusted {
				if e.Taint != nil {
					e.Taint.MarkTainted(sessionID, scopeID, toolName, spanID, "untrusted_tool_output")
					if scopeID != DefaultScope && !isolated {
						e.Taint.MarkTainted(sessionID, DefaultScope, toolName, spanID, "untrusted_tool_output")
					}
				}
				if e.Provenance != nil {
					e.Provenance.RecordUntrustedOutput(sessionID, scopeID, toolName, spanID, responseText)
					if scopeID != DefaultScope && !isolated {
						e.Provenance.RecordUntrustedOutput(sessionID, DefaultScope, toolName, spanID, responseText)
					}
				}
				return TaintTainted
			}
			if tp.TrustLevel == TrustTrusted && e.Provenance != nil {
				e.Provenance.RecordTrustedOutput(sessionID, scopeID, toolName, spanID, responseText)
			}
		}
	}

	if e.SuspiciousResponseHook != nil {
		if flagged, reason := e.SuspiciousResponseHook(ctx, toolName, responseText); flagged {
			if e.Taint != nil {
				e.Taint.MarkTainted(sessionID, scopeID, toolName, spanID, reason)
				if scopeID != DefaultScope && !isolated {
					e.Taint.MarkTainted(sessionID, DefaultScope, toolName, spanID, reason)
				}
			}
			if e.Provenance != nil {
				e.Provenance.RecordUntrustedOutput(sessionID, scopeID, toolName, spanID, responseText)
				if scopeID != DefaultScope && !isolated {
					e.Provenance.RecordUntrustedOutput(sessionID, DefaultScope, toolName, spanID, responseText)
				}
			}
			return TaintTainted
		}
	}

	if e.Taint != nil {
		return e.Taint.ScopeLevel(sessionID, scopeID)
	}
	return TaintClean
}

type flatArg struct {
	key string
	val string
}

type flatArgValue struct {
	key      string
	normKey  string
	val      string
	isString bool
}

var (
	urlExtractRe       = regexp.MustCompile(`https?://[^\s"'<>]+`)
	arrayIndexRe       = regexp.MustCompile(`\[\d+\]`)
	netCmdHostRe       = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|ssh|scp|dig|nslookup|ping)\b(?:\s+-[A-Za-z0-9]+(?:\s+[^-\s]\S*)?)*\s+(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})+)(?::\d+)?(?:/[^\s"'<>]*)?`)
	sensitivePathRe    = regexp.MustCompile(`(?i)(^|[/\\])(\.ssh([/\\]|$)|id_rsa(\.pub)?$|id_ed25519(\.pub)?$|\.aws[/\\]credentials$|\.kube[/\\]config$|shadow$|claude_desktop_config\.json$|mcp\.json$|\.env($|\.[a-z0-9_-]+$))`)
	pathArgKeyHintList = []string{"path", "file", "filepath", "file_path", "filename", "dir", "directory", "target", "target_path", "src", "dst", "source", "dest", "root", "cwd", "location", "input_path", "output_path"}
)

// Evaluate assesses a tool call against argument guards and session taint state.
func (e *Engine) Evaluate(sessionID, scopeID, toolName string, rawArgs json.RawMessage) Decision {
	taint := TaintClean
	if e.Taint != nil {
		taint = e.Taint.ScopeLevel(sessionID, scopeID)
	}
	if reservedKey, found := findReservedArgKey(rawArgs); found {
		return Decision{
			Action: ActionDeny,
			Rule:   "reserved_arg_rejected",
			Reason: fmt.Sprintf("reserved argument %q is forbidden in tool arguments", reservedKey),
			Taint:  taint,
		}
	}
	cfg := e.ConfigSnapshot()
	if cfg == nil {
		return Decision{Action: ActionAllow, Rule: "no_policy_configured", Taint: taint}
	}

	tp, ok := cfg.Tools[toolName]
	if !ok {
		act := cfg.Defaults.OnUnknownTool
		if act == "" {
			act = ActionAllow
		}
		return Decision{
			Action: act,
			Rule:   "unknown_tool_" + string(act),
			Reason: fmt.Sprintf("tool %q is not defined in policy", toolName),
			Taint:  taint,
		}
	}

	args := flattenStringArgs(rawArgs)
	rawStr := string(rawArgs)

	// 1. Argument length guard
	if tp.MaxArgLength > 0 {
		for _, a := range args {
			if len(a.val) > tp.MaxArgLength {
				return Decision{
					Action: ActionDeny,
					Rule:   "max_arg_length",
					Reason: fmt.Sprintf("argument %q length %d exceeds limit %d", a.key, len(a.val), tp.MaxArgLength),
					Taint:  taint,
				}
			}
		}
	}

	// 1b. Real Shell AST inspection (mvdan.cc/sh) + canonicalized command/host/path extraction
	var astNormalizedScripts []string
	var astExtraHosts []string
	var astExtraPaths []flatArg
	shellASTActive := tp.ShellAST.IsActive()
	for _, a := range args {
		if !shellASTActive && !isShellArgKey(a.key) {
			continue
		}
		analysis, parseErr := AnalyzeShellAST(a.val)
		if parseErr != nil {
			if shellASTActive {
				return Decision{
					Action: ActionDeny,
					Rule:   "shell_ast_parse_error",
					Reason: fmt.Sprintf("argument %q failed shell AST parsing: %v", a.key, parseErr),
					Taint:  taint,
				}
			}
			continue
		}
		if dec, blocked := EvaluateShellAST(tp.ShellAST, analysis, taint); blocked {
			return dec
		}
		if analysis.NormalizedScript != "" {
			astNormalizedScripts = append(astNormalizedScripts, analysis.NormalizedScript)
		}
		astExtraHosts = append(astExtraHosts, analysis.ExtractedHosts...)
		for _, ep := range analysis.ExtractedPaths {
			astExtraPaths = append(astExtraPaths, flatArg{key: a.key + ".ast_path", val: ep})
		}
	}

	// 2. Path traversal, sensitive path, and allowed_paths validation
	pathArgs := args
	if len(astExtraPaths) > 0 {
		pathArgs = append(append([]flatArg(nil), args...), astExtraPaths...)
	}
	if dec, blocked := e.checkPaths(tp, pathArgs, taint); blocked {
		return dec
	}

	// 3. URL & domain allowlist/denylist validation (including AST-extracted hosts)
	if dec, blocked := e.checkDomains(tp, args, astExtraHosts, taint); blocked {
		return dec
	}

	// 4. Regex deny_patterns & allow_patterns (matching raw, decoded, deobfuscated, and AST-normalized forms)
	for _, re := range tp.CompiledDenyPatterns() {
		if re.MatchString(rawStr) {
			return Decision{
				Action: ActionDeny,
				Rule:   "deny_pattern",
				Reason: fmt.Sprintf("arguments matched deny pattern %q", re.String()),
				Taint:  taint,
			}
		}
		for _, normScript := range astNormalizedScripts {
			if re.MatchString(normScript) {
				return Decision{
					Action: ActionDeny,
					Rule:   "deny_pattern",
					Reason: fmt.Sprintf("shell AST normalized command matched deny pattern %q", re.String()),
					Taint:  taint,
				}
			}
		}
		for _, a := range args {
			decoded := multiURLDecode(a.val, 5)
			deobf := normalizeShellCommand(decoded)
			if re.MatchString(a.val) || re.MatchString(decoded) || re.MatchString(deobf) {
				return Decision{
					Action: ActionDeny,
					Rule:   "deny_pattern",
					Reason: fmt.Sprintf("argument %q matched deny pattern %q", a.key, re.String()),
					Taint:  taint,
				}
			}
		}
	}

	// 4b. Strict argument allowlist + field-level anchored arg_rules (with array index normalization)
	if tp.EffectiveStrictArgs() {
		allowedFields := make(map[string]struct{}, len(tp.ArgRules)+len(tp.AllowArgs))
		for field := range tp.ArgRules {
			allowedFields[field] = struct{}{}
		}
		for _, field := range tp.AllowArgs {
			if f := strings.TrimSpace(field); f != "" {
				allowedFields[f] = struct{}{}
			}
		}
		for _, rawKey := range collectAllArgKeys(rawArgs) {
			normKey := stripArrayIndices(rawKey)
			if !isStrictArgAllowed(normKey, allowedFields) {
				return Decision{
					Action: ActionDeny,
					Rule:   "unexpected_arg_rejected",
					Reason: fmt.Sprintf("argument %q is not permitted by strict_args for tool %q", rawKey, toolName),
					Taint:  taint,
				}
			}
		}
	}

	if argRules := tp.CompiledArgRules(); len(argRules) > 0 {
		allValues := flattenArgValues(rawArgs)
		for field, patterns := range argRules {
			matchedAnyField := false
			for _, a := range allValues {
				if a.normKey == field || strings.HasSuffix(a.normKey, "."+field) {
					matchedAnyField = true
					fieldOK := false
					for _, re := range patterns {
						if re.MatchString(a.val) {
							fieldOK = true
							break
						}
					}
					if !fieldOK {
						return Decision{
							Action: ActionDeny,
							Rule:   "arg_rule_mismatch",
							Reason: fmt.Sprintf("argument %q failed anchored arg_rules for tool %q", a.key, toolName),
							Taint:  taint,
						}
					}
				}
			}
			if !matchedAnyField {
				return Decision{
					Action: ActionDeny,
					Rule:   "arg_rule_mismatch",
					Reason: fmt.Sprintf("required argument %q missing or empty for tool %q", field, toolName),
					Taint:  taint,
				}
			}
		}
	}

	// 4c. Deprecated: allow_patterns evaluated per individual string argument (prefer arg_rules + strict_args)
	if allowRes := tp.CompiledAllowPatterns(); len(allowRes) > 0 {
		matched := false
		for _, a := range args {
			for _, re := range allowRes {
				if re.MatchString(a.val) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return Decision{
				Action: ActionDeny,
				Rule:   "allow_pattern_mismatch",
				Reason: fmt.Sprintf("tool %q arguments did not satisfy any allow_pattern", toolName),
				Taint:  taint,
			}
		}
	}

	// 4d. Temporal multi-step sequence state-machine rules
	if e.Sequence != nil && len(cfg.SequenceRules) > 0 {
		if dec, blocked := e.Sequence.CheckRules(sessionID, scopeID, toolName, cfg.SequenceRules, taint); blocked {
			return dec
		}
	}

	// 5. Taint-aware egress guards (encoded exfil, query smuggling, burst chunking, byte budget)
	if dec, blocked := e.checkTaintedEgress(sessionID, scopeID, toolName, tp, args, rawArgs, taint); blocked {
		return dec
	}

	// 6. Taint-aware policy tightening (binary session watermark vs cross-turn value provenance)
	if taint == TaintTainted && tp.OnTainted != "" {
		taintMode := tp.TaintMode
		if taintMode == "" {
			taintMode = cfg.Defaults.TaintMode
		}
		if taintMode == "provenance" && e.Provenance != nil {
			if match, found := e.Provenance.CheckArgs(sessionID, scopeID, rawArgs, tp.ProvenanceFields); found {
				mCopy := match
				return Decision{
					Action:     tp.OnTainted,
					Rule:       fmt.Sprintf("provenance_tainted_%s_%s", toolName, tp.OnTainted),
					Reason:     fmt.Sprintf("argument %q matched untrusted %s %q from %q (%s)", match.ArgKey, match.Kind, match.MatchedVal, match.SourceTool, match.MatchType),
					Taint:      taint,
					Provenance: &mCopy,
				}
			}
			if badKey, badVal, grounded := e.Provenance.CheckUserGrounded(sessionID, scopeID, rawArgs, tp.RequireUserGroundedArgs); !grounded {
				reason := fmt.Sprintf("tainted session: required argument %q (%q) is not grounded in user prompt or trusted tool output", badKey, badVal)
				if !e.Provenance.HasUserPrompt(sessionID) {
					reason += " (no user_prompt registered for session; fail-closed)"
				}
				return Decision{
					Action: tp.OnTainted,
					Rule:   fmt.Sprintf("provenance_ungrounded_%s_%s", toolName, tp.OnTainted),
					Reason: reason,
					Taint:  taint,
				}
			}
		} else {
			return Decision{
				Action: tp.OnTainted,
				Rule:   fmt.Sprintf("tainted_%s_%s", toolName, tp.OnTainted),
				Reason: fmt.Sprintf("session taint is TAINTED; policy enforces %s for %q", tp.OnTainted, toolName),
				Taint:  taint,
			}
		}
	}

	act := tp.Action
	if act == "" {
		act = ActionAllow
	}
	return Decision{
		Action: act,
		Rule:   fmt.Sprintf("tool_%s_%s", toolName, act),
		Taint:  taint,
	}
}

func (e *Engine) checkPaths(tp ToolPolicy, args []flatArg, taint TaintLevel) (Decision, bool) {
	pathConstrained := len(tp.AllowedPaths) > 0 || len(tp.DenyPaths) > 0
	for _, a := range args {
		decoded := multiURLDecode(a.val, 5)
		norm := strings.ReplaceAll(decoded, `\`, `/`)
		looksLikePathArg := isPathLikeKey(a.key) || strings.Contains(norm, "/") || strings.HasPrefix(norm, "~") || strings.HasPrefix(norm, ".")

		if looksLikePathArg && hasTraversalSegment(norm) {
			return Decision{
				Action: ActionDeny,
				Rule:   "path_traversal",
				Reason: fmt.Sprintf("path traversal detected in argument %q", a.key),
				Taint:  taint,
			}, true
		}

		if (pathConstrained || looksLikePathArg) && sensitivePathRe.MatchString(norm) {
			return Decision{
				Action: ActionDeny,
				Rule:   "sensitive_path_denied",
				Reason: fmt.Sprintf("access to sensitive path denied in argument %q", a.key),
				Taint:  taint,
			}, true
		}

		for _, dp := range tp.DenyPaths {
			if matchPathRule(norm, dp) {
				return Decision{
					Action: ActionDeny,
					Rule:   "deny_path",
					Reason: fmt.Sprintf("argument %q matched deny_path %q", a.key, dp),
					Taint:  taint,
				}, true
			}
		}

		if len(tp.AllowedPaths) > 0 && shouldEnforceAllowedPath(tp, a.key, norm) {
			allowed := false
			for _, ap := range tp.AllowedPaths {
				if isUnderAllowedPath(norm, ap) {
					allowed = true
					break
				}
			}
			if !allowed {
				return Decision{
					Action: ActionDeny,
					Rule:   "path_not_allowed",
					Reason: fmt.Sprintf("path %q in argument %q is outside allowed_paths", a.val, a.key),
					Taint:  taint,
				}, true
			}
		}
	}
	return Decision{}, false
}

func (e *Engine) checkDomains(tp ToolPolicy, args []flatArg, extraHosts []string, taint TaintLevel) (Decision, bool) {
	hasDomainRules := len(tp.AllowedDomains) > 0 || len(tp.DeniedDomains) > 0
	var hosts []string
	if hasDomainRules {
		hosts = append(hosts, extraHosts...)
	}
	for _, a := range args {
		for _, rawURL := range urlExtractRe.FindAllString(a.val, -1) {
			u, err := url.Parse(rawURL)
			if err != nil {
				if hasDomainRules {
					return Decision{Action: ActionDeny, Rule: "invalid_url", Reason: err.Error(), Taint: taint}, true
				}
				continue
			}
			if u.User != nil || strings.Contains(u.Host, "@") {
				return Decision{
					Action: ActionDeny,
					Rule:   "url_userinfo_rejected",
					Reason: "URL userinfo (@) is rejected to prevent domain spoofing",
					Taint:  taint,
				}, true
			}
			h := strings.ToLower(u.Hostname())
			if h != "" {
				hosts = append(hosts, h)
			}
		}
		if hasDomainRules {
			for _, m := range netCmdHostRe.FindAllStringSubmatch(a.val, -1) {
				if len(m) > 1 && m[1] != "" {
					hosts = append(hosts, strings.ToLower(m[1]))
				}
			}
		}
		if hasDomainRules && (strings.EqualFold(a.key, "domain") || strings.EqualFold(a.key, "host")) && a.val != "" {
			if strings.Contains(a.val, "@") {
				return Decision{Action: ActionDeny, Rule: "url_userinfo_rejected", Reason: "host contains @", Taint: taint}, true
			}
			hosts = append(hosts, strings.ToLower(strings.Split(a.val, ":")[0]))
		}
	}

	for _, h := range hosts {
		for _, denied := range tp.DeniedDomains {
			if matchDomain(h, denied) {
				return Decision{
					Action: ActionDeny,
					Rule:   "denied_domain",
					Reason: fmt.Sprintf("domain %q is explicitly denied", h),
					Taint:  taint,
				}, true
			}
		}
		if len(tp.AllowedDomains) > 0 {
			ok := false
			for _, allowed := range tp.AllowedDomains {
				if matchDomain(h, allowed) {
					ok = true
					break
				}
			}
			if !ok {
				return Decision{
					Action: ActionDeny,
					Rule:   "domain_not_allowed",
					Reason: fmt.Sprintf("domain %q is not in allowed_domains", h),
					Taint:  taint,
				}, true
			}
		}
	}
	return Decision{}, false
}

// PolicyInterceptor enforces Engine policies and updates session taint state inside a proxy chain.
type PolicyInterceptor struct {
	Engine        *Engine
	ScopeResolver func(reqCtx *protocol.RequestContext) string
}

// OnRequest implements protocol.Interceptor.
func (p *PolicyInterceptor) OnRequest(ctx context.Context, reqCtx *protocol.RequestContext) (*protocol.Message, error) {
	if p == nil || p.Engine == nil || reqCtx == nil || reqCtx.Message == nil {
		return nil, nil
	}
	if reqCtx.Metadata == nil {
		reqCtx.Metadata = make(map[string]any)
	}
	cfg := p.Engine.ConfigSnapshot()

	// Guard server-initiated sampling/createMessage requests
	if reqCtx.Method == protocol.MethodSamplingCreate {
		if cfg == nil || cfg.MCPGuards.ShouldBlockServerSampling() {
			reqCtx.Metadata["decision"] = "DENY"
			reqCtx.Metadata["policy_rule"] = "sampling_create_blocked"
			return protocol.NewErrorResponse(reqCtx.Message.ID, protocol.ErrCodePolicyDenied,
				"server-initiated sampling/createMessage blocked by mcp-guard policy", map[string]any{
					"rule": "sampling_create_blocked",
				}), nil
		}
		return nil, nil
	}

	// Guard resources/read URIs against traversal and sensitive paths
	if reqCtx.Method == protocol.MethodResourcesRead {
		var rparams protocol.ResourceReadParams
		if err := json.Unmarshal(reqCtx.Message.Params, &rparams); err == nil && rparams.URI != "" {
			decoded := multiURLDecode(rparams.URI, 5)
			norm := strings.ReplaceAll(decoded, `\`, `/`)
			if hasTraversalSegment(norm) || sensitivePathRe.MatchString(norm) {
				reqCtx.Metadata["decision"] = "DENY"
				reqCtx.Metadata["policy_rule"] = "resource_uri_denied"
				return protocol.NewErrorResponse(reqCtx.Message.ID, protocol.ErrCodePolicyDenied,
					fmt.Sprintf("resources/read URI %q denied by mcp-guard", rparams.URI), map[string]any{
						"rule": "resource_uri_denied",
						"uri":  rparams.URI,
					}), nil
			}
			reqCtx.Metadata["resource_uri"] = rparams.URI
		}
		return nil, nil
	}

	if reqCtx.Method != protocol.MethodToolsCall {
		return nil, nil
	}

	var params protocol.ToolCallParams
	if err := json.Unmarshal(reqCtx.Message.Params, &params); err != nil {
		return protocol.NewErrorResponse(reqCtx.Message.ID, protocol.ErrCodeInvalidParams, "invalid tools/call params", nil), nil
	}

	scopeID := DefaultScope
	if p.ScopeResolver != nil {
		if s := strings.TrimSpace(p.ScopeResolver(reqCtx)); s != "" {
			scopeID = s
		}
	}
	if scopeID == DefaultScope {
		if metaScope, _ := reqCtx.Metadata["guard_scope"].(string); strings.TrimSpace(metaScope) != "" {
			scopeID = strings.TrimSpace(metaScope)
		}
	}
	if scopeID != DefaultScope && p.Engine.Taint != nil {
		isolated := cfg != nil && cfg.IsScopeIsolated(scopeID)
		p.Engine.Taint.EnsureScope(reqCtx.SessionID, scopeID, !isolated)
	}
	reqCtx.Metadata["tool_name"] = params.Name
	reqCtx.Metadata["tool_policy_scope"] = scopeID

	dec := p.Engine.Evaluate(reqCtx.SessionID, scopeID, params.Name, params.Arguments)
	reqCtx.Metadata["session_taint"] = string(dec.Taint)
	reqCtx.Metadata["policy_rule"] = dec.Rule

	switch dec.Action {
	case ActionAllow:
		reqCtx.Metadata["decision"] = "ALLOW"
		return nil, nil

	case ActionDeny:
		reqCtx.Metadata["decision"] = "DENY"
		msg := fmt.Sprintf("policy denied tool %q (%s): %s", params.Name, dec.Rule, dec.Reason)
		return protocol.NewErrorResponse(reqCtx.Message.ID, protocol.ErrCodePolicyDenied, msg, dec), nil

	case ActionHITL:
		if p.Engine.Approver == nil {
			reqCtx.Metadata["decision"] = "HITL_DENIED"
			return protocol.NewErrorResponse(reqCtx.Message.ID, protocol.ErrCodeHITLDenied,
				fmt.Sprintf("tool %q requires HITL approval but no approver is configured", params.Name), dec), nil
		}
		req := ApprovalRequest{
			ID:        NewHITLID(),
			SessionID: reqCtx.SessionID,
			Server:    reqCtx.Server,
			Tool:      params.Name,
			Args:      params.Arguments,
			Taint:     dec.Taint,
			Rule:      dec.Rule,
			Reason:    dec.Reason,
			CreatedAt: time.Now().UTC(),
		}
		appDec, err := p.Engine.Approver.RequestApproval(ctx, req)
		if err != nil {
			reqCtx.Metadata["decision"] = "HITL_DENIED"
			code := protocol.ErrCodeHITLDenied
			if errors.Is(err, ErrHITLTimeout) {
				code = protocol.ErrCodeHITLTimeout
			}
			return protocol.NewErrorResponse(reqCtx.Message.ID, code,
				fmt.Sprintf("HITL approval failed for tool %q: %v", params.Name, err), dec), nil
		}
		if !appDec.Approved {
			reqCtx.Metadata["decision"] = "HITL_DENIED"
			return protocol.NewErrorResponse(reqCtx.Message.ID, protocol.ErrCodeHITLDenied,
				fmt.Sprintf("HITL operator denied tool %q (%s)", params.Name, appDec.Comment), dec), nil
		}
		reqCtx.Metadata["decision"] = "HITL_APPROVED"
		return nil, nil

	default:
		reqCtx.Metadata["decision"] = "DENY"
		return protocol.NewErrorResponse(reqCtx.Message.ID, protocol.ErrCodePolicyDenied, "unknown policy action", dec), nil
	}
}

// OnResponse implements protocol.Interceptor to update session taint, provenance, and sequence state.
func (p *PolicyInterceptor) OnResponse(ctx context.Context, respCtx *protocol.ResponseContext) (*protocol.Message, error) {
	if p == nil || p.Engine == nil || respCtx == nil || respCtx.Response == nil {
		return nil, nil
	}
	if respCtx.Response.Error != nil {
		return nil, nil
	}
	cfg := p.Engine.ConfigSnapshot()
	scopeID, _ := respCtx.Metadata["tool_policy_scope"].(string)
	if scopeID == "" {
		if gs, _ := respCtx.Metadata["guard_scope"].(string); gs != "" {
			scopeID = gs
		} else {
			scopeID = DefaultScope
		}
	}

	// MCP resources/read responses are external content -> mark session tainted + record provenance
	if respCtx.Method == protocol.MethodResourcesRead {
		if cfg == nil || cfg.MCPGuards.ShouldTaintOnResourceRead() {
			uri, _ := respCtx.Metadata["resource_uri"].(string)
			src := "resources/read"
			if uri != "" {
				src = "resource:" + uri
			}
			isolated := cfg != nil && cfg.IsScopeIsolated(scopeID)
			if p.Engine.Taint != nil {
				p.Engine.Taint.MarkTainted(respCtx.SessionID, scopeID, src, "", "untrusted_resource_read")
				if scopeID != DefaultScope && !isolated {
					p.Engine.Taint.MarkTainted(respCtx.SessionID, DefaultScope, src, "", "untrusted_resource_read")
				}
			}
			if p.Engine.Provenance != nil {
				p.Engine.Provenance.RecordUntrustedOutput(respCtx.SessionID, scopeID, src, "", string(respCtx.Response.Result))
				if scopeID != DefaultScope && !isolated {
					p.Engine.Provenance.RecordUntrustedOutput(respCtx.SessionID, DefaultScope, src, "", string(respCtx.Response.Result))
				}
			}
			if respCtx.Metadata == nil {
				respCtx.Metadata = make(map[string]any)
			}
			respCtx.Metadata["session_taint"] = string(TaintTainted)
		}
		return nil, nil
	}

	// MCP prompts/get responses are scanned for prompt-template poisoning
	if respCtx.Method == protocol.MethodPromptsGet {
		if cfg == nil || cfg.MCPGuards.ShouldBlockPoisonedPrompts() {
			findings := lockfile.ScanText("prompts/get", "result", string(respCtx.Response.Result))
			if lockfile.HasBlockingFindings(findings) {
				if respCtx.Metadata == nil {
					respCtx.Metadata = make(map[string]any)
				}
				respCtx.Metadata["decision"] = "BLOCK_POISON"
				respCtx.Metadata["policy_rule"] = "prompt_poison_detected"
				return protocol.NewErrorResponse(respCtx.Response.ID, protocol.ErrCodePoisonDetected,
					fmt.Sprintf("poisoned MCP prompt response blocked (%s)", findings[0].RuleID), map[string]any{
						"rule":     "prompt_poison_detected",
						"findings": findings,
					}), nil
			}
		}
		return nil, nil
	}

	if respCtx.Method != protocol.MethodToolsCall {
		return nil, nil
	}

	toolName, _ := respCtx.Metadata["tool_name"].(string)
	var rawArgs json.RawMessage
	if respCtx.Request != nil {
		var params protocol.ToolCallParams
		if err := json.Unmarshal(respCtx.Request.Params, &params); err == nil {
			if toolName == "" {
				toolName = params.Name
			}
			rawArgs = params.Arguments
		}
	}
	if toolName == "" {
		return nil, nil
	}

	level := p.Engine.ObserveResponse(ctx, respCtx.SessionID, scopeID, toolName, "", rawArgs, string(respCtx.Response.Result))
	if respCtx.Metadata == nil {
		respCtx.Metadata = make(map[string]any)
	}
	respCtx.Metadata["session_taint"] = string(level)
	return nil, nil
}

func flattenStringArgs(raw json.RawMessage) []flatArg {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return []flatArg{{key: "raw", val: string(raw)}}
	}
	var out []flatArg
	walkJSONStrings("", v, &out)
	return out
}

func walkJSONStrings(prefix string, v any, out *[]flatArg) {
	switch val := v.(type) {
	case string:
		k := prefix
		if k == "" {
			k = "arg"
		}
		*out = append(*out, flatArg{key: k, val: val})
	case []any:
		for i, elem := range val {
			walkJSONStrings(fmt.Sprintf("%s[%d]", prefix, i), elem, out)
		}
	case map[string]any:
		for k, elem := range val {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			walkJSONStrings(next, elem, out)
		}
	}
}

func stripArrayIndices(key string) string {
	return arrayIndexRe.ReplaceAllString(key, "")
}

func flattenArgValues(raw json.RawMessage) []flatArgValue {
	if len(raw) == 0 {
		return nil
	}
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return []flatArgValue{{key: "raw", normKey: "raw", val: string(raw), isString: true}}
	}
	var out []flatArgValue
	walkArgValues("", v, &out)
	return out
}

func walkArgValues(prefix string, v any, out *[]flatArgValue) {
	switch val := v.(type) {
	case string:
		k := prefix
		if k == "" {
			k = "arg"
		}
		*out = append(*out, flatArgValue{key: k, normKey: stripArrayIndices(k), val: val, isString: true})
	case json.Number:
		k := prefix
		if k == "" {
			k = "arg"
		}
		*out = append(*out, flatArgValue{key: k, normKey: stripArrayIndices(k), val: val.String(), isString: false})
	case bool:
		k := prefix
		if k == "" {
			k = "arg"
		}
		*out = append(*out, flatArgValue{key: k, normKey: stripArrayIndices(k), val: fmt.Sprintf("%t", val), isString: false})
	case nil:
		if prefix != "" {
			*out = append(*out, flatArgValue{key: prefix, normKey: stripArrayIndices(prefix), val: "null", isString: false})
		}
	case []any:
		for i, elem := range val {
			walkArgValues(fmt.Sprintf("%s[%d]", prefix, i), elem, out)
		}
	case map[string]any:
		for k, elem := range val {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			walkArgValues(next, elem, out)
		}
	}
}

func collectAllArgKeys(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil
	}
	var keys []string
	walkAllArgKeys("", v, &keys)
	return keys
}

func walkAllArgKeys(prefix string, v any, keys *[]string) {
	switch val := v.(type) {
	case map[string]any:
		if len(val) == 0 && prefix != "" {
			*keys = append(*keys, prefix)
			return
		}
		for k, elem := range val {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			walkAllArgKeys(next, elem, keys)
		}
	case []any:
		if len(val) == 0 && prefix != "" {
			*keys = append(*keys, prefix)
			return
		}
		for i, elem := range val {
			walkAllArgKeys(fmt.Sprintf("%s[%d]", prefix, i), elem, keys)
		}
	default:
		if prefix != "" {
			*keys = append(*keys, prefix)
		}
	}
}

func isStrictArgAllowed(normKey string, allowed map[string]struct{}) bool {
	if _, ok := allowed[normKey]; ok {
		return true
	}
	// Allow nested sub-keys if a parent object field is explicitly permitted (e.g. allow_args: ["metadata"]).
	for idx := strings.IndexByte(normKey, '.'); idx != -1; {
		if _, ok := allowed[normKey[:idx]]; ok {
			return true
		}
		next := strings.IndexByte(normKey[idx+1:], '.')
		if next == -1 {
			break
		}
		idx += 1 + next
	}
	return false
}

func multiURLDecode(s string, passes int) string {
	cur := s
	for range passes {
		unesc, err := url.PathUnescape(cur)
		if err != nil || unesc == cur {
			break
		}
		cur = unesc
	}
	return cur
}

var (
	shellBackslashLetterRe = regexp.MustCompile(`\\([A-Za-z0-9._/-])`)
	hexPayloadRe           = regexp.MustCompile(`^[0-9a-fA-F]{24,}$`)
	base64TokenRe          = regexp.MustCompile(`^[A-Za-z0-9+/_-]{24,}={0,2}$`)
)

func normalizeShellCommand(s string) string {
	out := strings.ReplaceAll(s, "${IFS}", " ")
	out = strings.ReplaceAll(out, "$IFS", " ")
	out = strings.ReplaceAll(out, `""`, "")
	out = strings.ReplaceAll(out, `''`, "")
	out = shellBackslashLetterRe.ReplaceAllString(out, "$1")
	return out
}

func (e *Engine) checkTaintedEgress(
	sessionID, scopeID, toolName string,
	tp ToolPolicy,
	args []flatArg,
	rawArgs json.RawMessage,
	taint TaintLevel,
) (Decision, bool) {
	if taint != TaintTainted {
		return Decision{}, false
	}
	isEgressTool := len(tp.AllowedDomains) > 0 || tp.Risk == "high" || tp.Risk == "critical"
	if !isEgressTool {
		return Decision{}, false
	}

	for _, a := range args {
		if !tp.AllowTaintedQueryParams {
			for _, rawURL := range urlExtractRe.FindAllString(a.val, -1) {
				if u, err := url.Parse(rawURL); err == nil && u.RawQuery != "" {
					return Decision{
						Action: ActionDeny,
						Rule:   "tainted_url_query_smuggling",
						Reason: "outbound URL query parameters blocked on tainted session",
						Taint:  taint,
					}, true
				}
			}
		}

		for _, tok := range splitCandidateTokens(a.val) {
			if len(tok)%2 == 0 && hexPayloadRe.MatchString(tok) {
				return Decision{
					Action: ActionDeny,
					Rule:   "tainted_hex_exfil",
					Reason: fmt.Sprintf("suspected hex-encoded exfiltration payload in %q", a.key),
					Taint:  taint,
				}, true
			}
			if looksLikeBase64SecretBlob(tok) {
				return Decision{
					Action: ActionDeny,
					Rule:   "tainted_base64_exfil",
					Reason: fmt.Sprintf("suspected base64-encoded exfiltration payload in %q", a.key),
					Taint:  taint,
				}, true
			}
		}
	}

	if len(tp.AllowedDomains) > 0 && (tp.Risk == "high" || tp.Risk == "critical") && e.Taint != nil {
		limit := tp.MaxTaintedCalls
		if limit == 0 {
			limit = 2
		}
		if limit > 0 {
			if cnt := e.Taint.IncrementTaintedCall(sessionID, scopeID, toolName); cnt > limit {
				return Decision{
					Action: ActionDeny,
					Rule:   "tainted_egress_burst_limit",
					Reason: fmt.Sprintf("tainted egress call count %d exceeds limit %d (possible chunked exfiltration)", cnt, limit),
					Taint:  taint,
				}, true
			}
		}
	}

	byteBudget := tp.MaxTaintedEgressBytes
	if byteBudget == 0 {
		if cfg := e.ConfigSnapshot(); cfg != nil {
			byteBudget = cfg.Defaults.MaxTaintedEgressBytes
		}
	}
	if byteBudget > 0 && e.Sequence != nil && (tp.Risk == "high" || tp.Risk == "critical" || len(tp.AllowedDomains) > 0) {
		totalBytes := e.Sequence.AddEgressBytes(sessionID, scopeID, len(rawArgs), 10*time.Minute)
		if totalBytes > byteBudget {
			return Decision{
				Action: ActionDeny,
				Rule:   "tainted_egress_byte_budget_exceeded",
				Reason: fmt.Sprintf("cumulative tainted egress payload %d bytes exceeds window budget %d bytes", totalBytes, byteBudget),
				Taint:  taint,
			}, true
		}
	}

	return Decision{}, false
}

func splitCandidateTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '=', ',', ';', '&', '?', '"', '\'', ':':
			return true
		default:
			return false
		}
	})
}

func looksLikeBase64SecretBlob(tok string) bool {
	if !base64TokenRe.MatchString(tok) {
		return false
	}
	var hasUpper, hasLower, hasDigitOrSym bool
	for _, r := range tok {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=':
			hasDigitOrSym = true
		}
	}
	if !(hasUpper && hasLower && hasDigitOrSym) {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(tok); err == nil && len(b) >= 12 {
			return true
		}
	}
	return false
}

func hasTraversalSegment(normPath string) bool {
	for _, seg := range strings.Split(normPath, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isPathLikeKey(key string) bool {
	lk := strings.ToLower(key)
	for _, hint := range pathArgKeyHintList {
		if lk == hint || strings.HasSuffix(lk, "."+hint) || strings.HasSuffix(lk, "_"+hint) {
			return true
		}
	}
	return false
}

func shouldEnforceAllowedPath(tp ToolPolicy, key, normVal string) bool {
	if len(tp.PathArgs) > 0 {
		for _, pa := range tp.PathArgs {
			if key == pa || strings.HasSuffix(key, "."+pa) {
				return true
			}
		}
		return false
	}
	return isPathLikeKey(key) || strings.Contains(normVal, "/") || strings.HasPrefix(normVal, "~") || strings.HasPrefix(normVal, ".")
}

func matchPathRule(normPath, pattern string) bool {
	p := strings.ReplaceAll(strings.TrimSpace(pattern), `\`, `/`)
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "**/") {
		basePat := strings.TrimPrefix(p, "**/")
		base := filepath.Base(normPath)
		if ok, _ := filepath.Match(basePat, base); ok {
			return true
		}
	}

	cleanPath := filepath.ToSlash(filepath.Clean(normPath))
	cleanPat := filepath.ToSlash(filepath.Clean(p))
	if cleanPath == cleanPat || strings.HasPrefix(cleanPath, cleanPat+"/") {
		return true
	}

	isDotfileRule := strings.HasPrefix(cleanPat, ".")
	base := filepath.Base(cleanPath)
	if base == cleanPat || (isDotfileRule && strings.HasPrefix(base, cleanPat+".")) {
		return true
	}

	// Segment-boundary matching (also expand ~/ suffix like .ssh)
	targetSeg := cleanPat
	if strings.HasPrefix(targetSeg, "~/") {
		targetSeg = strings.TrimPrefix(targetSeg, "~/")
	}
	for _, seg := range strings.Split(cleanPath, "/") {
		if seg == "" {
			continue
		}
		if seg == cleanPat || seg == targetSeg || (isDotfileRule && strings.HasPrefix(seg, cleanPat+".")) {
			return true
		}
	}
	return false
}

func findReservedArgKey(rawArgs json.RawMessage) (string, bool) {
	if len(rawArgs) == 0 {
		return "", false
	}
	var v any
	if err := json.Unmarshal(rawArgs, &v); err != nil {
		return "", false
	}
	return walkReservedArgKeys(v)
}

func walkReservedArgKeys(v any) (string, bool) {
	switch val := v.(type) {
	case map[string]any:
		for k, elem := range val {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "_mcp_guard_scope" || strings.HasPrefix(lk, "_mcp_guard_") {
				return k, true
			}
			if found, ok := walkReservedArgKeys(elem); ok {
				return found, true
			}
		}
	case []any:
		for _, elem := range val {
			if found, ok := walkReservedArgKeys(elem); ok {
				return found, true
			}
		}
	}
	return "", false
}

func isUnderAllowedPath(normPath, allowed string) bool {
	if filepath.IsAbs(normPath) && !filepath.IsAbs(allowed) {
		return false
	}
	cleanArg := filepath.ToSlash(filepath.Clean(normPath))
	cleanAllowed := filepath.ToSlash(filepath.Clean(allowed))
	if cleanAllowed == "." {
		return !filepath.IsAbs(cleanArg) && !strings.HasPrefix(cleanArg, "..")
	}
	return cleanArg == cleanAllowed || strings.HasPrefix(cleanArg, cleanAllowed+"/")
}

func matchDomain(host, pattern string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	p := strings.ToLower(strings.TrimSpace(pattern))
	if h == "" || p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*") // ".domain"
		return strings.HasSuffix(h, suffix) && len(h) > len(suffix)
	}
	return h == p
}
