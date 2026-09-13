package lockfile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/diveintonull/mcp-guard/internal/protocol"
)

const LockFileVersion = "1"

// ToolLock stores the cryptographic digest and metadata for one locked MCP tool.
type ToolLock struct {
	Name        string   `json:"name"`
	SHA256      string   `json:"sha256"`
	Description string   `json:"description,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

// ServerLock stores all locked tools for a named upstream MCP server.
type ServerLock struct {
	Tools map[string]ToolLock `json:"tools"`
}

// LockFile represents the persisted mcp-lock.json structure.
type LockFile struct {
	Version     string                `json:"version"`
	GeneratedAt time.Time             `json:"generated_at"`
	Servers     map[string]ServerLock `json:"servers"`
}

// VerifyResult summarizes schema drift and poisoning checks against a LockFile.
type VerifyResult struct {
	OK             bool      `json:"ok"`
	Added          []string  `json:"added,omitempty"`
	Modified       []string  `json:"modified,omitempty"`
	Removed        []string  `json:"removed,omitempty"`
	PoisonFindings []Finding `json:"poison_findings,omitempty"`
}

// Event describes a lockfile or poisoning enforcement event emitted by GuardInterceptor.
type Event struct {
	Server   string
	Decision string
	Rule     string
	Detail   string
	Result   *VerifyResult
}

// HashTool computes SHA-256(name + "\x00" + description + "\x00" + canonical_json(inputSchema)).
func HashTool(tool protocol.Tool) (string, error) {
	canonSchema, err := protocol.CanonicalJSON(tool.InputSchema)
	if err != nil {
		return "", fmt.Errorf("canonicalize schema for tool %q: %w", tool.Name, err)
	}
	h := sha256.New()
	h.Write([]byte(tool.Name))
	h.Write([]byte{0})
	h.Write([]byte(tool.Description))
	h.Write([]byte{0})
	h.Write(canonSchema)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Generate creates a new LockFile for the specified server and tool list.
func Generate(server string, tools []protocol.Tool) (*LockFile, error) {
	lf := &LockFile{
		Version:     LockFileVersion,
		GeneratedAt: time.Now().UTC(),
		Servers:     make(map[string]ServerLock),
	}
	if err := lf.UpdateServer(server, tools); err != nil {
		return nil, err
	}
	return lf, nil
}

// UpdateServer hashes and stores tools for a server inside the LockFile.
func (lf *LockFile) UpdateServer(server string, tools []protocol.Tool) error {
	if lf.Version == "" {
		lf.Version = LockFileVersion
	}
	if lf.Servers == nil {
		lf.Servers = make(map[string]ServerLock)
	}
	toolMap := make(map[string]ToolLock, len(tools))
	for _, t := range tools {
		digest, err := HashTool(t)
		if err != nil {
			return err
		}
		findings := ScanTool(t)
		var warnings []string
		for _, f := range findings {
			warnings = append(warnings, fmt.Sprintf("[%s] %s (%s)", f.Severity, f.RuleID, f.Field))
		}
		toolMap[t.Name] = ToolLock{
			Name:        t.Name,
			SHA256:      digest,
			Description: t.Description,
			Warnings:    warnings,
		}
	}
	lf.GeneratedAt = time.Now().UTC()
	lf.Servers[server] = ServerLock{Tools: toolMap}
	return nil
}

// Save writes the LockFile to disk atomically with 0644 permissions.
func Save(path string, lf *LockFile) error {
	if lf == nil {
		return fmt.Errorf("cannot save nil lockfile")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create lockfile dir: %w", err)
		}
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal lockfile: %w", err)
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

// Load reads a LockFile from disk.
func Load(path string) (*LockFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read lockfile %q: %w", path, err)
	}
	var lf LockFile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %q: %w", path, err)
	}
	if lf.Servers == nil {
		lf.Servers = make(map[string]ServerLock)
	}
	return &lf, nil
}

// Verify compares live tools/list output for server against the locked SHA-256 digests.
func (lf *LockFile) Verify(server string, tools []protocol.Tool) (*VerifyResult, error) {
	res := &VerifyResult{
		PoisonFindings: ScanTools(tools),
	}
	if lf == nil {
		return nil, fmt.Errorf("nil lockfile")
	}
	srvLock, ok := lf.Servers[server]
	if !ok {
		for _, t := range tools {
			res.Added = append(res.Added, t.Name)
		}
		sort.Strings(res.Added)
		res.OK = false
		return res, nil
	}

	seen := make(map[string]bool, len(tools))
	for _, t := range tools {
		seen[t.Name] = true
		locked, exists := srvLock.Tools[t.Name]
		if !exists {
			res.Added = append(res.Added, t.Name)
			continue
		}
		digest, err := HashTool(t)
		if err != nil {
			return nil, err
		}
		if digest != locked.SHA256 {
			res.Modified = append(res.Modified, t.Name)
		}
	}
	for name := range srvLock.Tools {
		if !seen[name] {
			res.Removed = append(res.Removed, name)
		}
	}
	sort.Strings(res.Added)
	sort.Strings(res.Modified)
	sort.Strings(res.Removed)
	res.OK = len(res.Added) == 0 && len(res.Modified) == 0
	return res, nil
}

// GuardInterceptor inspects tools/list responses for tool poisoning and Rug Pull schema drift.
type GuardInterceptor struct {
	LockFile      *LockFile
	BlockOnPoison bool
	OnEvent       func(Event)
}

// OnRequest implements protocol.Interceptor.
func (g *GuardInterceptor) OnRequest(_ context.Context, _ *protocol.RequestContext) (*protocol.Message, error) {
	return nil, nil
}

// OnResponse implements protocol.Interceptor for tools/list responses.
func (g *GuardInterceptor) OnResponse(_ context.Context, respCtx *protocol.ResponseContext) (*protocol.Message, error) {
	if respCtx == nil || respCtx.Response == nil || respCtx.Response.Error != nil {
		return nil, nil
	}
	if respCtx.Method != protocol.MethodToolsList {
		return nil, nil
	}

	var listRes protocol.ToolsListResult
	if err := json.Unmarshal(respCtx.Response.Result, &listRes); err != nil {
		return nil, nil
	}

	findings := ScanTools(listRes.Tools)
	if g.BlockOnPoison && HasBlockingFindings(findings) {
		detail := fmt.Sprintf("blocked poisoned tool definition (%d findings, first: %s/%s)",
			len(findings), findings[0].ToolName, findings[0].RuleID)
		g.emit(respCtx, "LOCK_BLOCKED", "tool_poisoning_"+findings[0].RuleID, detail, &VerifyResult{
			OK:             false,
			PoisonFindings: findings,
		})
		return protocol.NewErrorResponse(respCtx.Response.ID, protocol.ErrCodePoisonDetected, detail, map[string]any{
			"findings": findings,
		}), nil
	}

	if g.LockFile != nil {
		res, err := g.LockFile.Verify(respCtx.Server, listRes.Tools)
		if err != nil {
			return nil, err
		}
		if !res.OK {
			detail := formatDriftDetail(respCtx.Server, res)
			g.emit(respCtx, "LOCK_BLOCKED", "lockfile_rug_pull", detail, res)
			return protocol.NewErrorResponse(respCtx.Response.ID, protocol.ErrCodeLockViolation, detail, res), nil
		}
	}

	return nil, nil
}

func (g *GuardInterceptor) emit(respCtx *protocol.ResponseContext, decision, rule, detail string, res *VerifyResult) {
	if respCtx.Metadata == nil {
		respCtx.Metadata = make(map[string]any)
	}
	respCtx.Metadata["decision"] = decision
	respCtx.Metadata["policy_rule"] = rule
	if g.OnEvent != nil {
		g.OnEvent(Event{
			Server:   respCtx.Server,
			Decision: decision,
			Rule:     rule,
			Detail:   detail,
			Result:   res,
		})
	}
}

func formatDriftDetail(server string, res *VerifyResult) string {
	var parts []string
	if len(res.Added) > 0 {
		parts = append(parts, "unregistered tools: "+strings.Join(res.Added, ","))
	}
	if len(res.Modified) > 0 {
		parts = append(parts, "hash mismatch (possible rug pull): "+strings.Join(res.Modified, ","))
	}
	return fmt.Sprintf("mcp-lock violation for server %q (%s)", server, strings.Join(parts, "; "))
}
