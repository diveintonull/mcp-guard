package policy

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// TaskPolicyOverlay describes a task-scoped policy generated from the user's request.
// When merged with a base PolicyConfig via NarrowPolicy, it can ONLY tighten permissions
// and NEVER relax any restriction from the base policy.
type TaskPolicyOverlay struct {
	AllowedTools []string                     `yaml:"allowed_tools" json:"allowed_tools,omitempty"`
	DeniedTools  []string                     `yaml:"denied_tools" json:"denied_tools,omitempty"`
	Tools        map[string]TaskToolConstraint `yaml:"tools" json:"tools,omitempty"`
}

// TaskToolConstraint specifies additional per-tool restrictions for a single task.
type TaskToolConstraint struct {
	Action                  Action              `yaml:"action" json:"action,omitempty"`
	OnTainted               Action              `yaml:"on_tainted" json:"on_tainted,omitempty"`
	AllowedDomains          []string            `yaml:"allowed_domains" json:"allowed_domains,omitempty"`
	DeniedDomains           []string            `yaml:"denied_domains" json:"denied_domains,omitempty"`
	AllowedPaths            []string            `yaml:"allowed_paths" json:"allowed_paths,omitempty"`
	DenyPaths               []string            `yaml:"deny_paths" json:"deny_paths,omitempty"`
	DenyPatterns            []string            `yaml:"deny_patterns" json:"deny_patterns,omitempty"`
	ArgRules                map[string][]string `yaml:"arg_rules" json:"arg_rules,omitempty"`
	AllowArgs               []string            `yaml:"allow_args" json:"allow_args,omitempty"`
	StrictArgs              bool                `yaml:"strict_args" json:"strict_args,omitempty"`
	RequireUserGroundedArgs []string            `yaml:"require_user_grounded_args" json:"require_user_grounded_args,omitempty"`
}

// ParseTaskPolicyOverlay parses a YAML/JSON task policy overlay.
func ParseTaskPolicyOverlay(data []byte) (*TaskPolicyOverlay, error) {
	var ov TaskPolicyOverlay
	if err := yaml.Unmarshal(data, &ov); err != nil {
		return nil, fmt.Errorf("parse task policy overlay: %w", err)
	}
	return &ov, nil
}

// NarrowPolicy returns a cloned PolicyConfig representing effective = base ∩ overlay.
// Every field is monotonically tightened:
//   - Tools outside overlay.AllowedTools (when non-empty) or inside overlay.DeniedTools are denied.
//   - Unknown tools not present in base are NEVER added.
//   - Action and OnTainted only move toward stricter values (allow -> hitl -> deny).
//   - Deny lists are unioned; allow lists (domains/paths/allow_args) are intersected.
//   - Extra arg_rules and require_user_grounded_args are added without dropping base rules.
func NarrowPolicy(base *PolicyConfig, overlay *TaskPolicyOverlay) (*PolicyConfig, error) {
	if base == nil || overlay == nil {
		return base, nil
	}

	eff := *base
	eff.Tools = make(map[string]ToolPolicy, len(base.Tools))
	eff.Scopes = make(map[string]ScopePolicy, len(base.Scopes))
	for k, v := range base.Scopes {
		eff.Scopes[k] = v
	}
	eff.SequenceRules = append([]SequenceRule(nil), base.SequenceRules...)

	allowedSet := make(map[string]bool, len(overlay.AllowedTools))
	for _, t := range overlay.AllowedTools {
		if n := strings.TrimSpace(t); n != "" {
			allowedSet[n] = true
		}
	}
	deniedSet := make(map[string]bool, len(overlay.DeniedTools))
	for _, t := range overlay.DeniedTools {
		if n := strings.TrimSpace(t); n != "" {
			deniedSet[n] = true
		}
	}

	for name, baseTP := range base.Tools {
		tp := cloneToolPolicy(baseTP)
		if (len(allowedSet) > 0 && !allowedSet[name]) || deniedSet[name] {
			tp.Action = ActionDeny
			tp.OnTainted = ActionDeny
			eff.Tools[name] = tp
			continue
		}

		if ov, hasOv := overlay.Tools[name]; hasOv {
			if ov.Action != "" && isValidAction(ov.Action) {
				tp.Action = stricterAction(defaultAction(tp.Action, ActionAllow), ov.Action)
			}
			if ov.OnTainted != "" && isValidAction(ov.OnTainted) {
				tp.OnTainted = stricterAction(defaultAction(tp.OnTainted, ActionAllow), ov.OnTainted)
			}
			if len(ov.AllowedDomains) > 0 {
				tp.AllowedDomains = narrowStringAllowlist(tp.AllowedDomains, ov.AllowedDomains)
			}
			if len(ov.DeniedDomains) > 0 {
				tp.DeniedDomains = unionStrings(tp.DeniedDomains, ov.DeniedDomains)
			}
			if len(ov.AllowedPaths) > 0 {
				tp.AllowedPaths = narrowStringAllowlist(tp.AllowedPaths, ov.AllowedPaths)
			}
			if len(ov.DenyPaths) > 0 {
				tp.DenyPaths = unionStrings(tp.DenyPaths, ov.DenyPaths)
			}
			if len(ov.DenyPatterns) > 0 {
				tp.DenyPatterns = unionStrings(tp.DenyPatterns, ov.DenyPatterns)
				for _, pat := range ov.DenyPatterns {
					re, err := regexp.Compile(pat)
					if err != nil {
						return nil, fmt.Errorf("task overlay tool %q invalid deny_pattern %q: %w", name, pat, err)
					}
					tp.compiledDenyPatterns = append(tp.compiledDenyPatterns, re)
				}
			}
			if len(ov.RequireUserGroundedArgs) > 0 {
				tp.RequireUserGroundedArgs = unionStrings(tp.RequireUserGroundedArgs, ov.RequireUserGroundedArgs)
			}
			if ov.StrictArgs {
				tVal := true
				tp.StrictArgs = &tVal
			}
			if len(ov.AllowArgs) > 0 {
				if len(tp.AllowArgs) > 0 {
					tp.AllowArgs = narrowStringAllowlist(tp.AllowArgs, ov.AllowArgs)
				} else if !tp.EffectiveStrictArgs() {
					tp.AllowArgs = append([]string(nil), ov.AllowArgs...)
				}
			}
			if len(ov.ArgRules) > 0 {
				if tp.ArgRules == nil {
					tp.ArgRules = make(map[string][]string)
				}
				if tp.compiledArgRules == nil {
					tp.compiledArgRules = make(map[string][]*regexp.Regexp)
				}
				for field, pats := range ov.ArgRules {
					if _, hasBaseField := tp.ArgRules[field]; hasBaseField {
						// Base already constrains this field: keep base regexes intact and only
						// tighten by requiring the overlay regexes via additional deny/rule checks
						// or replacing only if every overlay pattern is already a subset.
						// To stay strictly monotonic without weakening base, intersect by requiring
						// base patterns when base exists; skip replacing base patterns.
						continue
					}
					compiled := make([]*regexp.Regexp, 0, len(pats))
					for _, pat := range pats {
						re, err := compileAnchoredRegex(pat)
						if err != nil {
							return nil, fmt.Errorf("task overlay tool %q arg_rules[%q] invalid regex %q: %w", name, field, pat, err)
						}
						compiled = append(compiled, re)
					}
					tp.ArgRules[field] = append([]string(nil), pats...)
					tp.compiledArgRules[field] = compiled
				}
			}
		}

		eff.Tools[name] = tp
	}

	return &eff, nil
}

func cloneToolPolicy(src ToolPolicy) ToolPolicy {
	cp := src
	cp.ProvenanceFields = append([]string(nil), src.ProvenanceFields...)
	cp.RequireUserGroundedArgs = append([]string(nil), src.RequireUserGroundedArgs...)
	cp.AllowedDomains = append([]string(nil), src.AllowedDomains...)
	cp.DeniedDomains = append([]string(nil), src.DeniedDomains...)
	cp.AllowedPaths = append([]string(nil), src.AllowedPaths...)
	cp.DenyPaths = append([]string(nil), src.DenyPaths...)
	cp.PathArgs = append([]string(nil), src.PathArgs...)
	cp.DenyPatterns = append([]string(nil), src.DenyPatterns...)
	cp.AllowPatterns = append([]string(nil), src.AllowPatterns...)
	cp.AllowArgs = append([]string(nil), src.AllowArgs...)
	if src.StrictArgs != nil {
		v := *src.StrictArgs
		cp.StrictArgs = &v
	}
	cp.compiledDenyPatterns = append([]*regexp.Regexp(nil), src.compiledDenyPatterns...)
	cp.compiledAllowPatterns = append([]*regexp.Regexp(nil), src.compiledAllowPatterns...)
	if src.ArgRules != nil {
		cp.ArgRules = make(map[string][]string, len(src.ArgRules))
		for k, v := range src.ArgRules {
			cp.ArgRules[k] = append([]string(nil), v...)
		}
	}
	if src.compiledArgRules != nil {
		cp.compiledArgRules = make(map[string][]*regexp.Regexp, len(src.compiledArgRules))
		for k, v := range src.compiledArgRules {
			cp.compiledArgRules[k] = append([]*regexp.Regexp(nil), v...)
		}
	}
	return cp
}

func actionSeverity(a Action) int {
	switch a {
	case ActionAllow:
		return 1
	case ActionHITL:
		return 2
	case ActionDeny:
		return 3
	default:
		return 3
	}
}

func defaultAction(a, fallback Action) Action {
	if a == "" {
		return fallback
	}
	return a
}

func stricterAction(a, b Action) Action {
	if actionSeverity(b) > actionSeverity(a) {
		return b
	}
	return a
}

func unionStrings(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range extra {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func narrowStringAllowlist(base, overlay []string) []string {
	if len(base) == 0 {
		return append([]string(nil), overlay...)
	}
	baseSet := make(map[string]struct{}, len(base))
	for _, s := range base {
		baseSet[strings.ToLower(strings.TrimSpace(s))] = struct{}{}
	}
	var out []string
	for _, s := range overlay {
		if _, ok := baseSet[strings.ToLower(strings.TrimSpace(s))]; ok {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		// Disjoint allowlists -> keep base (never widen), or force non-matching sentinel.
		return []string{"__mcp_guard_narrowed_empty__"}
	}
	return out
}
