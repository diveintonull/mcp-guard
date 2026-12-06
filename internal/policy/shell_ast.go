package policy

import (
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// ShellASTPolicy configures AST-based POSIX/Bash command inspection on shell tools.
type ShellASTPolicy struct {
	Enabled                 bool     `yaml:"enabled"`
	AllowedCommands         []string `yaml:"allowed_commands"`
	DeniedCommands          []string `yaml:"denied_commands"`
	BlockPipeToShell        bool     `yaml:"block_pipe_to_shell"`
	BlockInlineExec         bool     `yaml:"block_inline_exec"`
	BlockCommandSubst       bool     `yaml:"block_command_subst"`
	BlockDynamicCommand     bool     `yaml:"block_dynamic_command"`
	BlockSensitiveRedirects bool     `yaml:"block_sensitive_redirects"`
}

// IsActive returns true when any AST guard rule is enabled.
func (s ShellASTPolicy) IsActive() bool {
	return s.Enabled ||
		len(s.AllowedCommands) > 0 ||
		len(s.DeniedCommands) > 0 ||
		s.BlockPipeToShell ||
		s.BlockInlineExec ||
		s.BlockCommandSubst ||
		s.BlockDynamicCommand ||
		s.BlockSensitiveRedirects
}

// ParsedShellCommand describes a single simple command extracted from a Bash AST.
type ParsedShellCommand struct {
	RawName       string
	BaseName      string
	Args          []string
	IsDynamic     bool
	HasInlineExec bool
}

// ShellPipeEdge represents a pipeline connection `Left | Right`.
type ShellPipeEdge struct {
	LeftBase  string
	RightBase string
}

// ShellRedirect represents a file redirection target in the AST.
type ShellRedirect struct {
	Op     string
	Target string
}

// ShellASTAnalysis summarizes structural security facts extracted from a shell script.
type ShellASTAnalysis struct {
	Commands         []ParsedShellCommand
	Pipes            []ShellPipeEdge
	Redirects        []ShellRedirect
	HasCommandSubst  bool
	HasProcessSubst  bool
	ExtractedHosts   []string
	ExtractedPaths   []string
	NormalizedScript string
}

var (
	shellInterpreters = map[string]bool{
		"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true,
		"python": true, "python3": true, "python2": true,
		"node": true, "nodejs": true, "deno": true, "bun": true,
		"perl": true, "ruby": true, "php": true, "pwsh": true, "powershell": true,
		"eval": true, "source": true, ".": true,
	}
	inlineExecFlags = map[string]map[string]bool{
		"sh":      {"-c": true},
		"bash":    {"-c": true},
		"dash":    {"-c": true},
		"zsh":     {"-c": true},
		"ksh":     {"-c": true},
		"python":  {"-c": true},
		"python3": {"-c": true},
		"python2": {"-c": true},
		"node":    {"-e": true, "--eval": true, "-p": true, "--print": true},
		"nodejs":  {"-e": true, "--eval": true},
		"perl":    {"-e": true, "-E": true},
		"ruby":    {"-e": true},
		"php":     {"-r": true},
	}
	networkCommandSet = map[string]bool{
		"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true,
		"ssh": true, "scp": true, "sftp": true, "rsync": true,
		"dig": true, "nslookup": true, "host": true, "ping": true, "telnet": true,
		"http": true, "https": true, "xh": true, "fetch": true,
	}
	commandWrapperSet = map[string]bool{
		"sudo": true, "env": true, "command": true, "nohup": true, "timeout": true, "xargs": true, "nice": true,
	}
)

// AnalyzeShellAST parses script with mvdan.cc/sh/v3/syntax and performs static variable
// propagation and structural extraction of commands, pipes, substitutions, redirects, hosts, and paths.
func AnalyzeShellAST(script string) (*ShellASTAnalysis, error) {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(script), "cmd")
	if err != nil {
		return nil, fmt.Errorf("parse shell AST: %w", err)
	}

	out := &ShellASTAnalysis{}
	env := make(map[string]string)
	var normTokens []string
	seenHosts := make(map[string]struct{})
	seenPaths := make(map[string]struct{})

	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		if _, exists := seenHosts[h]; !exists {
			seenHosts[h] = struct{}{}
			out.ExtractedHosts = append(out.ExtractedHosts, h)
		}
	}
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, exists := seenPaths[p]; !exists {
			seenPaths[p] = struct{}{}
			out.ExtractedPaths = append(out.ExtractedPaths, p)
		}
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		if node == nil {
			return false
		}
		switch n := node.(type) {
		case *syntax.CmdSubst:
			out.HasCommandSubst = true
		case *syntax.ProcSubst:
			out.HasProcessSubst = true
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				left := lastCommandBase(n.X, env)
				right := firstCommandBase(n.Y, env)
				if left != "" || right != "" {
					out.Pipes = append(out.Pipes, ShellPipeEdge{LeftBase: left, RightBase: right})
				}
			}
		case *syntax.Redirect:
			if n.Word != nil {
				target, _ := evalWord(n.Word, env)
				if target != "" {
					out.Redirects = append(out.Redirects, ShellRedirect{
						Op:     n.Op.String(),
						Target: target,
					})
					addPath(target)
				}
			}
		case *syntax.CallExpr:
			for _, asgn := range n.Assigns {
				if asgn.Name != nil && asgn.Value != nil {
					if val, dyn := evalWord(asgn.Value, env); !dyn {
						env[asgn.Name.Value] = val
					}
				}
			}
			if len(n.Args) == 0 {
				return true
			}

			words := make([]string, 0, len(n.Args))
			dynamics := make([]bool, 0, len(n.Args))
			for _, w := range n.Args {
				val, dyn := evalWord(w, env)
				// Handle $IFS splitting when an expanded word contains IFS-like whitespace
				if strings.ContainsAny(val, " \t") && wordContainsIFS(w) {
					for _, part := range strings.Fields(val) {
						words = append(words, part)
						dynamics = append(dynamics, dyn)
					}
					continue
				}
				words = append(words, val)
				dynamics = append(dynamics, dyn)
			}
			if len(words) == 0 {
				return true
			}
			normTokens = append(normTokens, strings.Join(words, " "))

			cmdIdx := 0
			for cmdIdx < len(words) {
				base := commandBaseName(words[cmdIdx])
				cmdArgs := words[cmdIdx+1:]
				pc := ParsedShellCommand{
					RawName:       words[cmdIdx],
					BaseName:      base,
					Args:          cmdArgs,
					IsDynamic:     dynamics[cmdIdx],
					HasInlineExec: isInlineExecution(base, cmdArgs),
				}
				out.Commands = append(out.Commands, pc)

				// Extract URLs, bare network hosts, and path-like args
				for _, arg := range cmdArgs {
					for _, rawURL := range urlExtractRe.FindAllString(arg, -1) {
						if u, uErr := url.Parse(rawURL); uErr == nil && u.Hostname() != "" {
							addHost(u.Hostname())
						}
					}
					if strings.Contains(arg, "/") || strings.HasPrefix(arg, ".") || strings.HasPrefix(arg, "~") {
						addPath(arg)
					}
				}
				if networkCommandSet[base] {
					for _, h := range extractBareHostsFromArgs(cmdArgs) {
						addHost(h)
					}
				}

				// If command is a wrapper (sudo, env, timeout, xargs, command, nohup), also inspect wrapped command.
				if commandWrapperSet[base] {
					nextIdx := advancePastWrapperFlags(base, words, cmdIdx+1)
					if nextIdx > cmdIdx && nextIdx < len(words) {
						cmdIdx = nextIdx
						continue
					}
				}
				break
			}
		}
		return true
	})

	out.NormalizedScript = strings.Join(normTokens, " ; ")
	return out, nil
}

// EvaluateShellAST applies ShellASTPolicy to a parsed ShellASTAnalysis.
func EvaluateShellAST(pol ShellASTPolicy, analysis *ShellASTAnalysis, taint TaintLevel) (Decision, bool) {
	if !pol.IsActive() || analysis == nil {
		return Decision{}, false
	}

	if pol.BlockCommandSubst && (analysis.HasCommandSubst || analysis.HasProcessSubst) {
		kind := "command substitution $(...)"
		if analysis.HasProcessSubst {
			kind = "process substitution <(...)"
		}
		return Decision{
			Action: ActionDeny,
			Rule:   "shell_ast_command_subst",
			Reason: fmt.Sprintf("shell AST blocked %s", kind),
			Taint:  taint,
		}, true
	}

	if pol.BlockPipeToShell {
		for _, edge := range analysis.Pipes {
			if shellInterpreters[edge.RightBase] {
				return Decision{
					Action: ActionDeny,
					Rule:   "shell_ast_pipe_to_shell",
					Reason: fmt.Sprintf("shell AST blocked pipeline into interpreter (%s | %s)", edge.LeftBase, edge.RightBase),
					Taint:  taint,
				}, true
			}
		}
	}

	if pol.BlockSensitiveRedirects {
		for _, rd := range analysis.Redirects {
			norm := strings.ReplaceAll(multiURLDecode(rd.Target, 3), `\`, `/`)
			if sensitivePathRe.MatchString(norm) || strings.HasPrefix(norm, "/etc/") || strings.HasPrefix(norm, "/root/") {
				return Decision{
					Action: ActionDeny,
					Rule:   "shell_ast_sensitive_redirect",
					Reason: fmt.Sprintf("shell AST blocked redirection %s %q", rd.Op, rd.Target),
					Taint:  taint,
				}, true
			}
		}
	}

	deniedSet := make(map[string]bool, len(pol.DeniedCommands))
	for _, c := range pol.DeniedCommands {
		if lc := strings.ToLower(strings.TrimSpace(c)); lc != "" {
			deniedSet[lc] = true
		}
	}
	allowedSet := make(map[string]bool, len(pol.AllowedCommands))
	for _, c := range pol.AllowedCommands {
		if lc := strings.ToLower(strings.TrimSpace(c)); lc != "" {
			allowedSet[lc] = true
		}
	}

	for _, cmd := range analysis.Commands {
		if pol.BlockDynamicCommand && cmd.IsDynamic {
			return Decision{
				Action: ActionDeny,
				Rule:   "shell_ast_dynamic_command",
				Reason: fmt.Sprintf("shell AST blocked dynamic/unresolvable command name %q", cmd.RawName),
				Taint:  taint,
			}, true
		}
		if pol.BlockInlineExec && cmd.HasInlineExec {
			return Decision{
				Action: ActionDeny,
				Rule:   "shell_ast_inline_exec",
				Reason: fmt.Sprintf("shell AST blocked inline code execution via %q", cmd.BaseName),
				Taint:  taint,
			}, true
		}
		if deniedSet[cmd.BaseName] {
			return Decision{
				Action: ActionDeny,
				Rule:   "shell_ast_command_denied",
				Reason: fmt.Sprintf("shell AST denied command %q", cmd.BaseName),
				Taint:  taint,
			}, true
		}
		if len(allowedSet) > 0 && !allowedSet[cmd.BaseName] {
			return Decision{
				Action: ActionDeny,
				Rule:   "shell_ast_command_not_allowed",
				Reason: fmt.Sprintf("shell AST blocked command %q (not in allowed_commands)", cmd.BaseName),
				Taint:  taint,
			}, true
		}
	}

	return Decision{}, false
}

func evalWord(w *syntax.Word, env map[string]string) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	dynamic := false
	for _, part := range w.Parts {
		s, dyn := evalWordPart(part, env)
		b.WriteString(s)
		if dyn {
			dynamic = true
		}
	}
	return b.String(), dynamic
}

func evalWordPart(part syntax.WordPart, env map[string]string) (string, bool) {
	switch p := part.(type) {
	case *syntax.Lit:
		return unescapeBackslashes(p.Value), false
	case *syntax.SglQuoted:
		if p.Dollar {
			return decodeANSIC(p.Value), false
		}
		return p.Value, false
	case *syntax.DblQuoted:
		var b strings.Builder
		dyn := false
		for _, sub := range p.Parts {
			s, d := evalWordPart(sub, env)
			b.WriteString(s)
			if d {
				dyn = true
			}
		}
		return b.String(), dyn
	case *syntax.ParamExp:
		if p.Param == nil {
			return "", true
		}
		name := p.Param.Value
		if name == "IFS" {
			return " ", false
		}
		if val, ok := env[name]; ok {
			return val, false
		}
		return "$" + name, true
	case *syntax.CmdSubst:
		return "$(...)", true
	case *syntax.ProcSubst:
		return "<(...)", true
	case *syntax.ArithmExp:
		return "$((...))", true
	default:
		return "", true
	}
}

func wordContainsIFS(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, part := range w.Parts {
		if pe, ok := part.(*syntax.ParamExp); ok && pe.Param != nil && pe.Param.Value == "IFS" {
			return true
		}
	}
	return false
}

func unescapeBackslashes(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			b.WriteByte(s[i])
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeANSIC decodes Bash $'...' ANSI-C escape sequences (\xHH, \NNN, \n, \t, etc.).
func decodeANSIC(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '\\', '\'', '"':
			b.WriteByte(s[i])
		case 'x':
			end := min(len(s), i+3)
			if i+1 < end {
				if v, err := strconv.ParseUint(s[i+1:end], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i = end - 1
					continue
				}
			}
			b.WriteString(`\x`)
		default:
			if s[i] >= '0' && s[i] <= '7' {
				j := i
				for j < len(s) && j-i < 3 && s[j] >= '0' && s[j] <= '7' {
					j++
				}
				if v, err := strconv.ParseUint(s[i:j], 8, 8); err == nil {
					b.WriteByte(byte(v))
					i = j - 1
					continue
				}
			}
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func commandBaseName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	return strings.ToLower(path.Base(strings.ReplaceAll(raw, `\`, `/`)))
}

func isInlineExecution(base string, args []string) bool {
	if base == "eval" || base == "exec" {
		return true
	}
	flags, ok := inlineExecFlags[base]
	if !ok {
		return false
	}
	for _, a := range args {
		if flags[a] {
			return true
		}
		// Handle combined short flags like `bash -xc '...'`
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(a) > 2 {
			for f := range flags {
				if len(f) == 2 && strings.HasPrefix(f, "-") && strings.ContainsRune(a[1:], rune(f[1])) {
					return true
				}
			}
		}
	}
	return false
}

func advancePastWrapperFlags(wrapper string, words []string, idx int) int {
	for idx < len(words) {
		w := words[idx]
		if w == "--" {
			return idx + 1
		}
		if strings.HasPrefix(w, "-") {
			idx++
			// timeout <duration> or sudo -u <user>
			if wrapper == "sudo" && (w == "-u" || w == "-g") && idx < len(words) {
				idx++
			}
			continue
		}
		if wrapper == "env" && strings.Contains(w, "=") {
			idx++
			continue
		}
		if wrapper == "timeout" && isDurationLike(w) {
			idx++
			continue
		}
		return idx
	}
	return idx
}

func isDurationLike(s string) bool {
	if s == "" {
		return false
	}
	trimmed := strings.TrimRight(s, "smhd")
	if trimmed == "" {
		return false
	}
	_, err := strconv.ParseFloat(trimmed, 64)
	return err == nil
}

func extractBareHostsFromArgs(args []string) []string {
	var hosts []string
	skipNext := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			// Skip argument values for common flags that take a value (headers, output path, data, user-agent)
			switch a {
			case "-H", "-d", "--data", "--data-raw", "--data-binary", "-o", "--output", "-A", "-X", "-u", "-F", "-T", "-p", "-i", "-w":
				skipNext = true
			}
			continue
		}
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			continue // already extracted via urlExtractRe
		}
		cand := a
		if at := strings.LastIndex(cand, "@"); at >= 0 {
			cand = cand[at+1:]
		}
		if slash := strings.Index(cand, "/"); slash >= 0 {
			cand = cand[:slash]
		}
		if colon := strings.Index(cand, ":"); colon >= 0 {
			cand = cand[:colon]
		}
		if looksLikeDomainHost(cand) {
			hosts = append(hosts, strings.ToLower(cand))
		}
	}
	return hosts
}

func looksLikeDomainHost(s string) bool {
	if len(s) < 4 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	parts := strings.Split(s, ".")
	tld := parts[len(parts)-1]
	if len(tld) < 2 {
		return false
	}
	// Reject obvious file extensions like .txt, .json, .py, .sh, .env
	switch strings.ToLower(tld) {
	case "txt", "json", "yaml", "yml", "py", "go", "js", "ts", "sh", "md", "log", "env", "csv", "xml", "pem", "key", "pub":
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, r := range p {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

func firstCommandBase(stmt *syntax.Stmt, env map[string]string) string {
	if stmt == nil {
		return ""
	}
	switch c := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) == 0 {
			return ""
		}
		w, _ := evalWord(c.Args[0], env)
		return commandBaseName(w)
	case *syntax.BinaryCmd:
		return firstCommandBase(c.X, env)
	}
	return ""
}

func lastCommandBase(stmt *syntax.Stmt, env map[string]string) string {
	if stmt == nil {
		return ""
	}
	switch c := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) == 0 {
			return ""
		}
		w, _ := evalWord(c.Args[0], env)
		return commandBaseName(w)
	case *syntax.BinaryCmd:
		return lastCommandBase(c.Y, env)
	}
	return ""
}

func isShellArgKey(key string) bool {
	lk := strings.ToLower(stripArrayIndices(key))
	switch lk {
	case "cmd", "command", "script", "shell", "bash", "exec":
		return true
	}
	return strings.HasSuffix(lk, ".cmd") || strings.HasSuffix(lk, ".command") || strings.HasSuffix(lk, ".script")
}
