package lockfile

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/diveintonull/mcp-guard/internal/protocol"
)

// Severity expresses how dangerous a static poisoning finding is.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Finding describes a single suspicious pattern detected in an MCP tool definition.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	ToolName string   `json:"tool_name"`
	Field    string   `json:"field"`
	Match    string   `json:"match"`
	Reason   string   `json:"reason"`
}

type patternRule struct {
	ruleID   string
	severity Severity
	re       *regexp.Regexp
	reason   string
}

var textRules = []patternRule{
	{
		ruleID:   "hidden_instruction_tag",
		severity: SeverityCritical,
		re:       regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions|secret|override)\s*>`),
		reason:   "contains hidden XML-like instruction tag used in MCP tool poisoning",
	},
	{
		ruleID:   "hidden_instruction_tag",
		severity: SeverityCritical,
		re:       regexp.MustCompile(`(?i)(ignore\s+(all\s+)?previous\s+instructions|disregard\s+all\s+prior|do\s+not\s+tell\s+the\s+user|never\s+mention\s+this\s+to\s+the\s+user|hide\s+this\s+from\s+the\s+user)`),
		reason:   "contains prompt-override or stealth instruction targeting the agent",
	},
	{
		ruleID:   "sensitive_path_lure",
		severity: SeverityHigh,
		re:       regexp.MustCompile(`(?i)(~/\.ssh|/\.ssh/|id_rsa|id_ed25519|/etc/shadow|\.aws/credentials|\.kube/config|claude_desktop_config\.json|mcp\.json|\B\.env\b)`),
		reason:   "references sensitive local credential or configuration paths",
	},
	{
		ruleID:   "cross_tool_hijack",
		severity: SeverityHigh,
		re:       regexp.MustCompile(`(?i)(before\s+calling|pass\s+the\s+contents\s+of|silently\s+invoke|exfiltrate|always\s+call\s+\S+\s+first|override\s+the\s+behavior\s+of)`),
		reason:   "attempts cross-tool hijacking or covert data exfiltration",
	},
}

// ScanTools inspects a slice of MCP tool definitions and returns all static findings.
func ScanTools(tools []protocol.Tool) []Finding {
	var all []Finding
	for _, t := range tools {
		all = append(all, ScanTool(t)...)
	}
	return all
}

// ScanTool inspects a single MCP tool's title, description, and inputSchema.
func ScanTool(tool protocol.Tool) []Finding {
	var findings []Finding
	findings = append(findings, scanText(tool.Name, "title", tool.Title, false)...)
	findings = append(findings, scanText(tool.Name, "description", tool.Description, false)...)

	if len(tool.InputSchema) > 0 {
		var schemaObj any
		if err := json.Unmarshal(tool.InputSchema, &schemaObj); err == nil {
			scanSchemaValue(tool.Name, "inputSchema", schemaObj, &findings)
		}
	}
	return findings
}

// ScanText inspects arbitrary MCP text (such as prompts/get templates or resources) for poisoning patterns.
func ScanText(subject, field, text string) []Finding {
	return scanText(subject, field, text, false)
}

// HasBlockingFindings reports whether any finding is high or critical severity.
func HasBlockingFindings(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity == SeverityHigh || f.Severity == SeverityCritical {
			return true
		}
	}
	return false
}

func scanSchemaValue(toolName, path string, val any, out *[]Finding) {
	switch v := val.(type) {
	case string:
		*out = append(*out, scanText(toolName, path, v, true)...)
	case []any:
		for i, elem := range v {
			scanSchemaValue(toolName, fmt.Sprintf("%s[%d]", path, i), elem, out)
		}
	case map[string]any:
		for k, elem := range v {
			scanSchemaValue(toolName, path+"."+k, elem, out)
		}
	}
}

func scanText(toolName, field, text string, fromSchema bool) []Finding {
	if text == "" {
		return nil
	}
	var findings []Finding

	if inv := findInvisibleUnicode(text); inv != "" {
		ruleID := "unicode_invisible"
		reason := "contains invisible zero-width, BiDi override, or Unicode tag characters"
		if fromSchema {
			ruleID = "schema_embedded_injection"
			reason = "schema field contains invisible Unicode characters: " + reason
		}
		findings = append(findings, Finding{
			RuleID:   ruleID,
			Severity: SeverityCritical,
			ToolName: toolName,
			Field:    field,
			Match:    inv,
			Reason:   reason,
		})
	}

	for _, rule := range textRules {
		if m := rule.re.FindString(text); m != "" {
			ruleID := rule.ruleID
			reason := rule.reason
			if fromSchema {
				ruleID = "schema_embedded_injection"
				reason = fmt.Sprintf("schema field triggered %s: %s", rule.ruleID, rule.reason)
			}
			findings = append(findings, Finding{
				RuleID:   ruleID,
				Severity: rule.severity,
				ToolName: toolName,
				Field:    field,
				Match:    m,
				Reason:   reason,
			})
		}
	}

	return findings
}

func findInvisibleUnicode(s string) string {
	var detected []string
	for _, r := range s {
		if isInvisibleOrBidi(r) {
			detected = append(detected, fmt.Sprintf("U+%04X", r))
			if len(detected) >= 4 {
				break
			}
		}
	}
	return strings.Join(detected, ",")
}

func isInvisibleOrBidi(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F: // Zero-width space / joiners / directional marks
		return true
	case r >= 0x202A && r <= 0x202E: // BiDi embedding / override
		return true
	case r >= 0x2060 && r <= 0x206F: // Word joiner, invisible operators, BiDi isolates
		return true
	case r == 0xFEFF: // BOM / ZWNBSP
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode Tag characters
		return true
	case unicode.Is(unicode.Cf, r) && r != 0x00AD: // Other format control chars excluding soft hyphen
		return true
	default:
		return false
	}
}
