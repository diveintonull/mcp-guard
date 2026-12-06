package policy

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"time"

	"gopkg.in/yaml.v3"
)

// Action represents a policy enforcement outcome.
type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
	ActionHITL  Action = "hitl"
)

// TrustLevel classifies whether a tool's output comes from a trusted or untrusted source.
type TrustLevel string

const (
	TrustTrusted   TrustLevel = "trusted"
	TrustUntrusted TrustLevel = "untrusted"
)

// PolicyConfig models the declarative YAML policy configuration for mcp-guard.
type PolicyConfig struct {
	Version       string                 `yaml:"version"`
	Defaults      DefaultsConfig         `yaml:"defaults"`
	MCPGuards     MCPGuardsConfig        `yaml:"mcp_guards"`
	Scopes        map[string]ScopePolicy `yaml:"scopes"`
	Tools         map[string]ToolPolicy  `yaml:"tools"`
	SequenceRules []SequenceRule         `yaml:"sequence_rules"`
	Secrets       SecretsConfig          `yaml:"secrets"`
}

// MCPGuardsConfig controls security enforcement on non-tool MCP primitives
// (resources/read, prompts/get, and server-initiated sampling/createMessage).
type MCPGuardsConfig struct {
	TaintOnResourceRead  *bool `yaml:"taint_on_resource_read"`
	BlockPoisonedPrompts *bool `yaml:"block_poisoned_prompts"`
	BlockServerSampling  *bool `yaml:"block_server_sampling"`
}

func (m MCPGuardsConfig) ShouldTaintOnResourceRead() bool {
	return m.TaintOnResourceRead == nil || *m.TaintOnResourceRead
}

func (m MCPGuardsConfig) ShouldBlockPoisonedPrompts() bool {
	return m.BlockPoisonedPrompts == nil || *m.BlockPoisonedPrompts
}

func (m MCPGuardsConfig) ShouldBlockServerSampling() bool {
	return m.BlockServerSampling == nil || *m.BlockServerSampling
}

// ScopePolicy configures isolation behavior for a named transport-layer scope.
type ScopePolicy struct {
	Isolated bool `yaml:"isolated"`
}

// IsScopeIsolated returns true only when scopeID is explicitly declared isolated in policy.
func (c *PolicyConfig) IsScopeIsolated(scopeID string) bool {
	if c == nil || scopeID == "" || scopeID == DefaultScope {
		return false
	}
	sp, ok := c.Scopes[scopeID]
	return ok && sp.Isolated
}

// DefaultsConfig defines fallback behavior and global gateway settings.
type DefaultsConfig struct {
	OnUnknownTool         Action        `yaml:"on_unknown_tool"`
	TaintMode             string        `yaml:"taint_mode"` // binary (default) | provenance
	MaxTaintedEgressBytes int           `yaml:"max_tainted_egress_bytes"`
	HITLTimeout           string        `yaml:"hitl_timeout"`
	HITLTimeoutDuration   time.Duration `yaml:"-"`
	HITLWebhookURL        string        `yaml:"hitl_webhook_url"`
	ClassifierURL         string        `yaml:"classifier_url"`
}

// ToolPolicy configures trust level, taint behavior, and argument validation for a tool.
type ToolPolicy struct {
	TrustLevel              TrustLevel          `yaml:"trust_level"`
	Risk                    string              `yaml:"risk"`
	Action                  Action              `yaml:"action"`
	OnTainted               Action              `yaml:"on_tainted"`
	TaintMode               string              `yaml:"taint_mode"` // binary | provenance (inherits defaults.taint_mode)
	ProvenanceFields        []string            `yaml:"provenance_fields"`
	RequireUserGroundedArgs []string            `yaml:"require_user_grounded_args"`
	AllowedDomains          []string            `yaml:"allowed_domains"`
	DeniedDomains           []string            `yaml:"denied_domains"`
	AllowedPaths            []string            `yaml:"allowed_paths"`
	DenyPaths               []string            `yaml:"deny_paths"`
	PathArgs                []string            `yaml:"path_args"`
	DenyPatterns            []string            `yaml:"deny_patterns"`
	// Deprecated: AllowPatterns matches when any single argument matches a pattern.
	// Prefer ArgRules combined with StrictArgs and AllowArgs.
	AllowPatterns           []string            `yaml:"allow_patterns"`
	ArgRules                map[string][]string `yaml:"arg_rules"`
	AllowArgs               []string            `yaml:"allow_args"`
	StrictArgs              *bool               `yaml:"strict_args"`
	MaxArgLength            int                 `yaml:"max_arg_length"`
	AllowTaintedQueryParams bool                `yaml:"allow_tainted_query_params"`
	MaxTaintedCalls         int                 `yaml:"max_tainted_calls"`
	MaxTaintedEgressBytes   int                 `yaml:"max_tainted_egress_bytes"`
	ShellAST                ShellASTPolicy      `yaml:"shell_ast"`

	compiledDenyPatterns  []*regexp.Regexp
	compiledAllowPatterns []*regexp.Regexp
	compiledArgRules      map[string][]*regexp.Regexp
}

// CompiledDenyPatterns returns precompiled regexps for DenyPatterns.
func (tp ToolPolicy) CompiledDenyPatterns() []*regexp.Regexp {
	return tp.compiledDenyPatterns
}

// CompiledAllowPatterns returns precompiled anchored regexps for AllowPatterns.
func (tp ToolPolicy) CompiledAllowPatterns() []*regexp.Regexp {
	return tp.compiledAllowPatterns
}

// CompiledArgRules returns precompiled anchored regexps per field name.
func (tp ToolPolicy) CompiledArgRules() map[string][]*regexp.Regexp {
	return tp.compiledArgRules
}

// EffectiveStrictArgs returns true when strict_args is explicitly set to true,
// or by default for high/critical risk tools that configure arg_rules or allow_args.
func (tp ToolPolicy) EffectiveStrictArgs() bool {
	if tp.StrictArgs != nil {
		return *tp.StrictArgs
	}
	return (tp.Risk == "high" || tp.Risk == "critical") && (len(tp.ArgRules) > 0 || len(tp.AllowArgs) > 0)
}

// SecretsConfig configures credential brokering and response redaction.
type SecretsConfig struct {
	RedactInResponse bool                     `yaml:"redact_in_response"`
	CustomPatterns   []SecretPatternConfig    `yaml:"custom_patterns"`
	Bindings         map[string]SecretBinding `yaml:"bindings"`
}

// SecretPatternConfig defines an additional regex pattern to scrub from tool responses.
type SecretPatternConfig struct {
	Name     string         `yaml:"name"`
	Pattern  string         `yaml:"pattern"`
	compiled *regexp.Regexp `yaml:"-"`
}

// Compiled returns the precompiled regex for this custom secret pattern.
func (s SecretPatternConfig) Compiled() *regexp.Regexp {
	return s.compiled
}

// SecretBinding maps an upstream MCP server to a scoped credential injection rule.
type SecretBinding struct {
	EnvVar       string        `yaml:"env_var"`
	Header       string        `yaml:"header"`
	HeaderPrefix string        `yaml:"header_prefix"`
	SourceEnv    string        `yaml:"source_env"`
	Value        string        `yaml:"value"`
	Scope        string        `yaml:"scope"`
	TTL          string        `yaml:"ttl"`
	TTLDuration  time.Duration `yaml:"-"`
}

// LoadConfig reads, parses, normalizes, and validates a YAML policy file.
func LoadConfig(path string) (*PolicyConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	return ParseConfig(data)
}

// ParseConfig parses, normalizes, and validates YAML policy bytes.
func ParseConfig(data []byte) (*PolicyConfig, error) {
	var cfg PolicyConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *PolicyConfig) normalizeAndValidate() error {
	if c.Version == "" {
		c.Version = "1"
	}
	if c.Defaults.OnUnknownTool == "" {
		c.Defaults.OnUnknownTool = ActionAllow
	} else if !isValidAction(c.Defaults.OnUnknownTool) {
		return fmt.Errorf("invalid defaults.on_unknown_tool: %q", c.Defaults.OnUnknownTool)
	}
	if c.Defaults.TaintMode != "" && c.Defaults.TaintMode != "binary" && c.Defaults.TaintMode != "provenance" {
		return fmt.Errorf("invalid defaults.taint_mode: %q (want binary or provenance)", c.Defaults.TaintMode)
	}
	if c.Defaults.MaxTaintedEgressBytes < 0 {
		return fmt.Errorf("defaults.max_tainted_egress_bytes cannot be negative")
	}

	if c.Defaults.HITLTimeout == "" {
		c.Defaults.HITLTimeoutDuration = 60 * time.Second
	} else {
		d, err := time.ParseDuration(c.Defaults.HITLTimeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid defaults.hitl_timeout %q: %v", c.Defaults.HITLTimeout, err)
		}
		c.Defaults.HITLTimeoutDuration = d
	}

	if c.Tools == nil {
		c.Tools = make(map[string]ToolPolicy)
	}
	for name, tp := range c.Tools {
		if tp.TrustLevel != "" && tp.TrustLevel != TrustTrusted && tp.TrustLevel != TrustUntrusted {
			return fmt.Errorf("tool %q has invalid trust_level %q", name, tp.TrustLevel)
		}
		if tp.Action != "" && !isValidAction(tp.Action) {
			return fmt.Errorf("tool %q has invalid action %q", name, tp.Action)
		}
		if tp.OnTainted != "" && !isValidAction(tp.OnTainted) {
			return fmt.Errorf("tool %q has invalid on_tainted %q", name, tp.OnTainted)
		}
		if tp.TaintMode != "" && tp.TaintMode != "binary" && tp.TaintMode != "provenance" {
			return fmt.Errorf("tool %q has invalid taint_mode %q", name, tp.TaintMode)
		}
		if tp.MaxArgLength < 0 {
			return fmt.Errorf("tool %q max_arg_length cannot be negative", name)
		}
		if tp.MaxTaintedEgressBytes < 0 {
			return fmt.Errorf("tool %q max_tainted_egress_bytes cannot be negative", name)
		}

		tp.compiledDenyPatterns = make([]*regexp.Regexp, 0, len(tp.DenyPatterns))
		for _, pat := range tp.DenyPatterns {
			re, err := regexp.Compile(pat)
			if err != nil {
				return fmt.Errorf("tool %q invalid deny_pattern %q: %w", name, pat, err)
			}
			tp.compiledDenyPatterns = append(tp.compiledDenyPatterns, re)
		}

		tp.compiledAllowPatterns = make([]*regexp.Regexp, 0, len(tp.AllowPatterns))
		for _, pat := range tp.AllowPatterns {
			re, err := compileAnchoredRegex(pat)
			if err != nil {
				return fmt.Errorf("tool %q invalid allow_pattern %q: %w", name, pat, err)
			}
			tp.compiledAllowPatterns = append(tp.compiledAllowPatterns, re)
		}

		if len(tp.ArgRules) > 0 {
			tp.compiledArgRules = make(map[string][]*regexp.Regexp, len(tp.ArgRules))
			for field, pats := range tp.ArgRules {
				compiled := make([]*regexp.Regexp, 0, len(pats))
				for _, pat := range pats {
					re, err := compileAnchoredRegex(pat)
					if err != nil {
						return fmt.Errorf("tool %q arg_rules[%q] invalid regex %q: %w", name, field, pat, err)
					}
					compiled = append(compiled, re)
				}
				tp.compiledArgRules[field] = compiled
			}
		}

		c.Tools[name] = tp
	}

	for i, sr := range c.SequenceRules {
		if sr.Name == "" {
			return fmt.Errorf("sequence_rules[%d] requires non-empty name", i)
		}
		if len(sr.AfterTools) == 0 || len(sr.BlockTools) == 0 {
			return fmt.Errorf("sequence_rules[%d] (%q) requires non-empty after_tools and block_tools", i, sr.Name)
		}
		if sr.Action == "" {
			sr.Action = ActionDeny
		} else if !isValidAction(sr.Action) {
			return fmt.Errorf("sequence_rules[%d] (%q) invalid action %q", i, sr.Name, sr.Action)
		}
		if sr.Window != "" {
			d, err := time.ParseDuration(sr.Window)
			if err != nil || d <= 0 {
				return fmt.Errorf("sequence_rules[%d] (%q) invalid window %q: %v", i, sr.Name, sr.Window, err)
			}
			sr.WindowDuration = d
		}
		if sr.AfterArgPattern != "" {
			re, err := regexp.Compile(sr.AfterArgPattern)
			if err != nil {
				return fmt.Errorf("sequence_rules[%d] (%q) invalid after_arg_pattern %q: %w", i, sr.Name, sr.AfterArgPattern, err)
			}
			sr.compiledAfterArg = re
		}
		sr.afterToolSet = make(map[string]bool, len(sr.AfterTools))
		for _, t := range sr.AfterTools {
			sr.afterToolSet[t] = true
		}
		sr.blockToolSet = make(map[string]bool, len(sr.BlockTools))
		for _, t := range sr.BlockTools {
			sr.blockToolSet[t] = true
		}
		c.SequenceRules[i] = sr
	}

	for i, sp := range c.Secrets.CustomPatterns {
		if sp.Name == "" || sp.Pattern == "" {
			return fmt.Errorf("secrets.custom_patterns[%d] requires non-empty name and pattern", i)
		}
		re, err := regexp.Compile(sp.Pattern)
		if err != nil {
			return fmt.Errorf("secrets.custom_patterns[%d] invalid regex %q: %w", i, sp.Pattern, err)
		}
		c.Secrets.CustomPatterns[i].compiled = re
	}

	if c.Secrets.Bindings == nil {
		c.Secrets.Bindings = make(map[string]SecretBinding)
	}
	for srv, b := range c.Secrets.Bindings {
		if b.TTL != "" {
			d, err := time.ParseDuration(b.TTL)
			if err != nil || d <= 0 {
				return fmt.Errorf("secrets.bindings[%q] invalid ttl %q: %v", srv, b.TTL, err)
			}
			b.TTLDuration = d
		}
		if b.Header != "" && b.HeaderPrefix == "" && b.Header == "Authorization" {
			b.HeaderPrefix = "Bearer "
		}
		c.Secrets.Bindings[srv] = b
	}

	return nil
}

// ToolsRequiringUserPrompt returns the sorted tool names that configure require_user_grounded_args.
// Because standard MCP stdio/HTTP transports do not carry the user's original prompt, those rules
// fail closed unless the agent/harness injects user_prompt via policy-server (/v1/session) or
// values are grounded by a trust_level: trusted tool in the same session.
func (c *PolicyConfig) ToolsRequiringUserPrompt() []string {
	if c == nil {
		return nil
	}
	var tools []string
	for name, tp := range c.Tools {
		if len(tp.RequireUserGroundedArgs) > 0 {
			tools = append(tools, name)
		}
	}
	sort.Strings(tools)
	return tools
}

func isValidAction(a Action) bool {
	return a == ActionAllow || a == ActionDeny || a == ActionHITL
}

func compileAnchoredRegex(pat string) (*regexp.Regexp, error) {
	if _, err := regexp.Compile(pat); err != nil {
		return nil, err
	}
	return regexp.Compile(`\A(?:` + pat + `)\z`)
}
