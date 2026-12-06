package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/diveintonull/mcp-guard/internal/admin"
	"github.com/diveintonull/mcp-guard/internal/gateway"
	"github.com/diveintonull/mcp-guard/internal/lockfile"
	"github.com/diveintonull/mcp-guard/internal/policy"
	"github.com/diveintonull/mcp-guard/internal/protocol"
	"github.com/diveintonull/mcp-guard/internal/sandbox"
	"github.com/diveintonull/mcp-guard/internal/trace"
	"github.com/diveintonull/mcp-guard/internal/vault"
)

const appVersion = "0.2.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "proxy":
		err = runProxy(os.Args[2:])
	case "gateway":
		err = runGateway(os.Args[2:])
	case "lock":
		err = runLock(os.Args[2:])
	case "scan":
		err = runScan(os.Args[2:])
	case "replay":
		err = runReplay(os.Args[2:])
	case "policy-diff":
		err = runPolicyDiff(os.Args[2:])
	case "approve":
		err = runApprove(os.Args[2:])
	case "policy-server":
		err = runPolicyServer(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("mcp-guard v%s\n", appVersion)
		return
	case "help", "--help", "-h":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `mcp-guard - Transparent MCP runtime security gateway & observability platform

Usage:
  mcp-guard proxy         [flags] -- <server-cmd...>
  mcp-guard gateway       [flags] --config <gateway.yaml>
  mcp-guard lock          [flags] -- <server-cmd...>
  mcp-guard scan          [flags] [-- <server-cmd...>]
  mcp-guard replay        [flags] [trace_id]
  mcp-guard policy-diff   --trace-dir <dir> --old <v1.yaml> --new <v2.yaml>
  mcp-guard approve       [flags] [list | <approval_id> --allow|--deny]
  mcp-guard policy-server [flags]
  mcp-guard version`)
}

func runProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	mode := fs.String("mode", "stdio", "proxy transport mode: stdio or http")
	serverName := fs.String("server", "", "logical upstream server name")
	lockPath := fs.String("lock", "", "path to mcp-lock.json")
	policyPath := fs.String("policy", "", "path to YAML policy file")
	hitlAddr := fs.String("hitl-addr", "", "optional HTTP listen address for HITL approval queue (e.g. 127.0.0.1:18090)")
	hitlToken := fs.String("hitl-token", "", "bearer token for --hitl-addr (defaults to MCP_GUARD_HITL_TOKEN or random 256-bit token)")
	hitlWebhook := fs.String("hitl-webhook", "", "optional webhook URL for HITL notifications")
	classifierURL := fs.String("classifier-url", "", "optional prompt-injection classifier HTTP base URL")
	traceDir := fs.String("trace-dir", "traces", "directory for JSONL/SQLite traces (empty to disable)")
	traceID := fs.String("trace-id", "", "explicit trace_id override")
	listenAddr := fs.String("listen", ":8080", "http proxy listen address")
	upstreamURL := fs.String("upstream", "", "upstream MCP HTTP URL (http mode)")
	scope := fs.String("scope", "", "transport-layer policy scope for stdio mode (must be declared in policy scopes to isolate)")
	adminAddr := fs.String("admin-addr", "", "optional HTTP listen address for embedded Web Security Console & Prometheus /metrics")
	adminToken := fs.String("admin-token", "", "bearer token for --admin-addr (defaults to MCP_GUARD_ADMIN_TOKEN or random 256-bit token)")
	enableSandbox := fs.Bool("sandbox", false, "wrap local stdio upstream server in Linux bubblewrap (bwrap) OS sandbox")
	sandboxRW := fs.String("sandbox-rw", "", "comma-separated read-write paths exposed inside --sandbox")
	sandboxDenyNet := fs.Bool("sandbox-deny-net", true, "deny network access inside --sandbox (--unshare-net)")
	blockPoison := fs.Bool("block-poison", true, "block poisoned tool definitions in tools/list")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var lf *lockfile.LockFile
	if *lockPath != "" {
		loaded, err := lockfile.Load(*lockPath)
		if err != nil {
			return err
		}
		lf = loaded
	}

	var polCfg *policy.PolicyConfig
	if *policyPath != "" {
		loadedPol, err := policy.LoadConfig(*policyPath)
		if err != nil {
			return err
		}
		polCfg = loadedPol
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var adminSrv *admin.Server
	var onRecord func(trace.Record)
	if *adminAddr != "" {
		adminSrv = admin.NewServer(nil)
		if tok := resolveToken(*adminToken, "MCP_GUARD_ADMIN_TOKEN"); tok != "" {
			adminSrv.AuthToken = tok
		}
		fmt.Fprintf(os.Stderr, "[mcp-guard] admin console listening on http://%s (Authorization: Bearer %s)\n", *adminAddr, adminSrv.AuthToken)
		onRecord = adminSrv.Publish
	}

	if polCfg != nil {
		if groundedTools := polCfg.ToolsRequiringUserPrompt(); len(groundedTools) > 0 {
			logger.Warn("policy configures require_user_grounded_args in MCP proxy mode without a user_prompt channel; affected tools will fail closed unless grounded by trust_level: trusted tools (use policy-server /v1/session for prompt grounding)",
				"tools", groundedTools)
		}
	}

	var rec *trace.Recorder
	if *traceDir != "" {
		var err error
		rec, err = trace.NewRecorder(trace.RecorderConfig{Dir: *traceDir, OnRecord: onRecord})
		if err != nil {
			return err
		}
		defer func() { _ = rec.Close() }()
	}

	guard := &lockfile.GuardInterceptor{
		LockFile:      lf,
		BlockOnPoison: *blockPoison,
		OnEvent: func(ev lockfile.Event) {
			logger.Warn("lockfile guard triggered", "server", ev.Server, "decision", ev.Decision, "rule", ev.Rule, "detail", ev.Detail)
		},
	}

	var taintTracker *policy.TaintTracker
	var policyIC *policy.PolicyInterceptor
	if polCfg != nil {
		taintTracker = policy.NewTaintTracker()
		whURL := *hitlWebhook
		if whURL == "" {
			whURL = polCfg.Defaults.HITLWebhookURL
		}
		approver := policy.NewQueueApprover(polCfg.Defaults.HITLTimeoutDuration, whURL)
		if tok := resolveToken(*hitlToken, "MCP_GUARD_HITL_TOKEN"); tok != "" {
			approver.AuthToken = tok
		}
		approver.OnPending = func(req policy.ApprovalRequest) {
			fmt.Fprintf(os.Stderr, "[HITL PENDING] id=%s tool=%s rule=%s (approve via: mcp-guard approve %s --allow)\n",
				req.ID, req.Tool, req.Rule, req.ID)
		}
		if adminSrv != nil {
			adminSrv.Approver = approver
		}
		if *hitlAddr != "" {
			addr := *hitlAddr
			fmt.Fprintf(os.Stderr, "[mcp-guard] HITL approval API listening on http://%s (Authorization: Bearer %s)\n", addr, approver.AuthToken)
			go func() {
				if err := approver.StartServer(ctx, addr); err != nil {
					logger.Warn("hitl server stopped", "error", err)
				}
			}()
		}
		clfURL := *classifierURL
		if clfURL == "" {
			clfURL = polCfg.Defaults.ClassifierURL
		}
		var clfHook func(context.Context, string, string) (bool, string)
		if clfURL != "" {
			clfHook = policy.NewClassifierClient(clfURL).CheckResponse
		}
		policyIC = &policy.PolicyInterceptor{
			Engine: &policy.Engine{
				Config:                 polCfg,
				Taint:                  taintTracker,
				Provenance:             policy.NewProvenanceTracker(),
				Sequence:               policy.NewSequenceTracker(),
				Approver:               approver,
				SuspiciousResponseHook: clfHook,
			},
			ScopeResolver: func(reqCtx *protocol.RequestContext) string {
				if reqCtx != nil && reqCtx.Metadata != nil {
					if s, _ := reqCtx.Metadata["guard_scope"].(string); strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
				return ""
			},
		}
	}

	var broker *vault.Broker
	if polCfg != nil {
		broker = vault.NewBroker(polCfg.Secrets, nil)
	} else {
		broker = vault.NewBroker(policy.SecretsConfig{RedactInResponse: true}, nil)
	}
	redactionIC := &vault.RedactionInterceptor{
		Broker:  broker,
		Enabled: polCfg == nil || polCfg.Secrets.RedactInResponse,
	}

	var traceIC *trace.TraceInterceptor
	if rec != nil {
		tid := *traceID
		if tid == "" {
			tid = fmt.Sprintf("run_%s", time.Now().UTC().Format("20060102_150405"))
		}
		traceIC = &trace.TraceInterceptor{
			Recorder: rec,
			TraceID:  tid,
		}
		if taintTracker != nil {
			traceIC.TaintLookup = func(sessionID string) string {
				return string(taintTracker.Level(sessionID))
			}
		}
	}

	if policyIC != nil && *policyPath != "" {
		pPath := *policyPath
		reloadFn := func() error {
			newCfg, err := policy.LoadConfig(pPath)
			if err != nil {
				return err
			}
			policyIC.Engine.ReloadConfig(newCfg)
			return nil
		}
		if adminSrv != nil {
			adminSrv.OnReload = reloadFn
		}
		sighupCh := make(chan os.Signal, 1)
		signal.Notify(sighupCh, syscall.SIGHUP)
		go func() {
			for {
				select {
				case <-ctx.Done():
					signal.Stop(sighupCh)
					return
				case <-sighupCh:
					if err := reloadFn(); err != nil {
						logger.Warn("policy SIGHUP reload failed", "error", err)
					} else if adminSrv != nil {
						adminSrv.RecordPolicyReload()
					}
				}
			}
		}()
	}

	if adminSrv != nil {
		aAddr := *adminAddr
		go func() {
			if err := adminSrv.ListenAndServe(ctx, aAddr); err != nil {
				logger.Warn("admin console stopped", "error", err)
			}
		}()
	}

	chain := protocol.NewChainInterceptor(guard, policyIC, redactionIC, traceIC)

	switch strings.ToLower(*mode) {
	case "stdio":
		cmdArgs := fs.Args()
		if len(cmdArgs) == 0 {
			return errors.New("stdio proxy requires upstream server command after --")
		}
		srv := *serverName
		if srv == "" {
			srv = cmdArgs[0]
		}
		childEnv, err := broker.StdioEnv(srv, os.Environ())
		if err != nil {
			return err
		}
		childBin, childArgs := cmdArgs[0], cmdArgs[1:]
		if *enableSandbox {
			var rwPaths []string
			for _, p := range strings.Split(*sandboxRW, ",") {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					rwPaths = append(rwPaths, trimmed)
				}
			}
			wBin, wArgs, _, sbErr := sandbox.WrapCommand(sandbox.Config{
				Enabled:        true,
				ReadWritePaths: rwPaths,
				DenyNetwork:    *sandboxDenyNet,
			}, childBin, childArgs)
			if sbErr != nil {
				return sbErr
			}
			childBin, childArgs = wBin, wArgs
		}
		proxy, err := protocol.NewStdioProxy(protocol.StdioProxyConfig{
			ServerName:  srv,
			Command:     childBin,
			Args:        childArgs,
			Env:         childEnv,
			Scope:       strings.TrimSpace(*scope),
			Interceptor: chain,
			Stderr:      os.Stderr,
			Logger:      logger,
		})
		if err != nil {
			return err
		}
		return proxy.Run(ctx, os.Stdin, os.Stdout)

	case "http":
		if *upstreamURL == "" {
			return errors.New("http proxy requires --upstream URL")
		}
		srv := *serverName
		if srv == "" {
			srv = *upstreamURL
		}
		var onSessionExpire func(string)
		if policyIC != nil && policyIC.Engine != nil {
			onSessionExpire = policyIC.Engine.ClearSession
		} else if taintTracker != nil {
			onSessionExpire = taintTracker.ClearSession
		}
		proxy, err := protocol.NewHTTPProxy(protocol.HTTPProxyConfig{
			ServerName:      srv,
			UpstreamURL:     *upstreamURL,
			ListenAddr:      *listenAddr,
			Interceptor:     chain,
			OnSessionExpire: onSessionExpire,
			HeaderInjector: func(server string, h http.Header) {
				if injErr := broker.InjectHTTPHeaders(server, h); injErr != nil {
					logger.Warn("vault header injection failed", "server", server, "error", injErr)
				}
			},
			Logger: logger,
		})
		if err != nil {
			return err
		}
		return proxy.ListenAndServe(ctx)

	default:
		return fmt.Errorf("unsupported proxy mode %q", *mode)
	}
}

func runLock(args []string) error {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	mode := fs.String("mode", "stdio", "upstream transport mode: stdio or http")
	serverName := fs.String("server", "", "logical server name in lockfile")
	outPath := fs.String("out", "mcp-lock.json", "output lockfile path")
	upstreamURL := fs.String("upstream", "", "upstream MCP HTTP URL (http mode)")
	strict := fs.Bool("strict", false, "fail if high/critical poisoning findings are detected")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tools, resolvedServer, err := fetchUpstreamTools(ctx, *mode, *serverName, *upstreamURL, fs.Args())
	if err != nil {
		return err
	}

	findings := lockfile.ScanTools(tools)
	for _, f := range findings {
		fmt.Fprintf(os.Stderr, "[%s] %s (%s.%s): %s\n", f.Severity, f.RuleID, f.ToolName, f.Field, f.Reason)
	}
	if *strict && lockfile.HasBlockingFindings(findings) {
		return fmt.Errorf("lock aborted: %d poisoning finding(s) detected in strict mode", len(findings))
	}

	var lf *lockfile.LockFile
	if existing, loadErr := lockfile.Load(*outPath); loadErr == nil {
		lf = existing
		if err := lf.UpdateServer(resolvedServer, tools); err != nil {
			return err
		}
	} else {
		lf, err = lockfile.Generate(resolvedServer, tools)
		if err != nil {
			return err
		}
	}
	if err := lockfile.Save(*outPath, lf); err != nil {
		return err
	}
	fmt.Printf("Locked %d tool(s) for server %q -> %s\n", len(tools), resolvedServer, *outPath)
	return nil
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	mode := fs.String("mode", "stdio", "source mode: stdio, http, or file")
	filePath := fs.String("file", "", "JSON file containing tools/list result or tool array")
	upstreamURL := fs.String("upstream", "", "upstream MCP HTTP URL (http mode)")
	asJSON := fs.Bool("json", false, "output findings as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var tools []protocol.Tool
	if *mode == "file" || *filePath != "" {
		if *filePath == "" {
			return errors.New("file scan requires --file path")
		}
		var err error
		tools, err = loadToolsFromFile(*filePath)
		if err != nil {
			return err
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		var err error
		tools, _, err = fetchUpstreamTools(ctx, *mode, "", *upstreamURL, fs.Args())
		if err != nil {
			return err
		}
	}

	findings := lockfile.ScanTools(tools)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"tools_scanned": len(tools),
			"findings":      findings,
		})
	} else {
		fmt.Printf("Scanned %d tool(s): %d finding(s)\n", len(tools), len(findings))
		for _, f := range findings {
			fmt.Printf("  - [%s] %s | tool=%s field=%s | %s (match=%q)\n",
				f.Severity, f.RuleID, f.ToolName, f.Field, f.Reason, f.Match)
		}
	}
	if lockfile.HasBlockingFindings(findings) {
		return fmt.Errorf("blocking tool poisoning patterns detected (%d findings)", len(findings))
	}
	return nil
}

func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	traceDir := fs.String("trace-dir", "traces", "directory containing JSONL/SQLite traces")
	exportPath := fs.String("export", "", "export matched trace to JSONL file")
	verify := fs.Bool("verify", false, "verify SHA-256 tamper-evident audit hash chain")
	if err := fs.Parse(args); err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) == 0 {
		summaries, err := trace.ListTraces(*traceDir)
		if err != nil {
			return err
		}
		if len(summaries) == 0 {
			fmt.Println("No traces recorded.")
			return nil
		}
		for _, s := range summaries {
			fmt.Printf("%s | spans=%d blocked=%d tainted=%d | %s -> %s\n",
				s.TraceID, s.SpanCount, s.BlockedCount, s.TaintedSpans, s.FirstSeen, s.LastSeen)
		}
		return nil
	}

	records, err := trace.LoadTrace(*traceDir, rest[0])
	if err != nil {
		return err
	}
	if *verify {
		verified, vErr := trace.VerifyChain(records)
		if vErr != nil {
			return fmt.Errorf("audit hash chain verification FAILED: %w", vErr)
		}
		fmt.Printf("Audit hash chain VERIFIED: %d span(s) intact (SHA-256 chain valid)\n", verified)
	}
	if *exportPath != "" {
		f, err := os.Create(*exportPath)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		if err := trace.ExportJSONL(records, f); err != nil {
			return err
		}
		fmt.Printf("Exported %d span(s) to %s\n", len(records), *exportPath)
		return nil
	}
	return trace.FormatTimeline(records, os.Stdout)
}

func runPolicyDiff(args []string) error {
	fs := flag.NewFlagSet("policy-diff", flag.ContinueOnError)
	traceDir := fs.String("trace-dir", "traces", "directory containing recorded traces")
	oldPath := fs.String("old", "", "path to baseline policy YAML (required)")
	newPath := fs.String("new", "", "path to candidate policy YAML (required)")
	asJSON := fs.Bool("json", false, "output diff report as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *oldPath == "" || *newPath == "" {
		return errors.New("policy-diff requires both --old and --new YAML paths")
	}
	oldCfg, err := policy.LoadConfig(*oldPath)
	if err != nil {
		return err
	}
	newCfg, err := policy.LoadConfig(*newPath)
	if err != nil {
		return err
	}
	records, err := trace.LoadAllTraces(*traceDir)
	if err != nil {
		return err
	}
	report := policy.DiffPoliciesOnTraces(oldCfg, newCfg, records)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	return policy.FormatPolicyDiff(report, os.Stdout)
}

func runGateway(args []string) error {
	fs := flag.NewFlagSet("gateway", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to gateway YAML config (required)")
	listenOverride := fs.String("listen", "", "override listen address from gateway config")
	adminAddr := fs.String("admin-addr", "", "optional HTTP address for embedded Web Security Console & Prometheus /metrics")
	adminToken := fs.String("admin-token", "", "bearer token for --admin-addr (defaults to MCP_GUARD_ADMIN_TOKEN or random 256-bit token)")
	traceDir := fs.String("trace-dir", "traces", "directory for JSONL/SQLite traces (empty to disable)")
	watchInterval := fs.Duration("watch-policy", 2*time.Second, "poll interval for automatic policy hot reload (0 to disable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		return errors.New("gateway requires --config <gateway.yaml>")
	}
	gwCfg, err := gateway.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	listen := gwCfg.Listen
	if *listenOverride != "" {
		listen = *listenOverride
	}

	var polCfg *policy.PolicyConfig
	if gwCfg.PolicyPath != "" {
		polCfg, err = policy.LoadConfig(gwCfg.PolicyPath)
		if err != nil {
			return err
		}
	}
	var lf *lockfile.LockFile
	if gwCfg.LockPath != "" {
		lf, err = lockfile.Load(gwCfg.LockPath)
		if err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var approver *policy.QueueApprover
	if polCfg != nil {
		approver = policy.NewQueueApprover(polCfg.Defaults.HITLTimeoutDuration, polCfg.Defaults.HITLWebhookURL)
	}
	var adminSrv *admin.Server
	var onRecord func(trace.Record)
	if *adminAddr != "" {
		adminSrv = admin.NewServer(approver)
		if tok := resolveToken(*adminToken, "MCP_GUARD_ADMIN_TOKEN"); tok != "" {
			adminSrv.AuthToken = tok
		}
		fmt.Fprintf(os.Stderr, "[mcp-guard] admin console listening on http://%s (Authorization: Bearer %s)\n", *adminAddr, adminSrv.AuthToken)
		onRecord = adminSrv.Publish
	}
	if polCfg != nil {
		if groundedTools := polCfg.ToolsRequiringUserPrompt(); len(groundedTools) > 0 {
			fmt.Fprintf(os.Stderr, "[mcp-guard] WARNING: policy configures require_user_grounded_args for %v; MCP gateway does not receive user prompts, so these rules fail closed unless values come from trust_level: trusted tools\n", groundedTools)
		}
	}

	var rec *trace.Recorder
	if *traceDir != "" {
		rec, err = trace.NewRecorder(trace.RecorderConfig{Dir: *traceDir, OnRecord: onRecord})
		if err != nil {
			return err
		}
		defer func() { _ = rec.Close() }()
	}

	var broker *vault.Broker
	if polCfg != nil {
		broker = vault.NewBroker(polCfg.Secrets, nil)
	} else {
		broker = vault.NewBroker(policy.SecretsConfig{RedactInResponse: true}, nil)
	}

	backends := make([]gateway.UpstreamBackend, 0, len(gwCfg.Upstreams))
	for _, u := range gwCfg.Upstreams {
		switch strings.ToLower(u.Transport) {
		case "http":
			backends = append(backends, gateway.NewHTTPBackend(u.Name, u.URL, func(srv string, h http.Header) {
				_ = broker.InjectHTTPHeaders(srv, h)
			}))
		case "stdio":
			childEnv, envErr := broker.StdioEnv(u.Name, os.Environ())
			if envErr != nil {
				return envErr
			}
			sb, sbErr := gateway.NewStdioBackend(u.Name, u.Command, u.Args, childEnv, sandbox.Config{
				Enabled:        u.Sandbox,
				ReadWritePaths: u.SandboxRW,
				DenyNetwork:    u.DenyNetwork,
			})
			if sbErr != nil {
				return sbErr
			}
			backends = append(backends, sb)
		}
	}

	eng := policy.NewEngine(polCfg)
	eng.Approver = approver
	blockPoison := gwCfg.BlockPoison == nil || *gwCfg.BlockPoison
	var ttl time.Duration
	if gwCfg.SessionTTL != "" {
		ttl, _ = time.ParseDuration(gwCfg.SessionTTL)
	}

	vg, err := gateway.NewVirtualGateway(backends, gateway.Options{
		NamespaceSeparator: gwCfg.NamespaceSeparator,
		Engine:             eng,
		LockFile:           lf,
		BlockPoison:        blockPoison,
		Broker:             broker,
		Recorder:           rec,
		PolicyPath:         gwCfg.PolicyPath,
		SessionTTL:         ttl,
		MaxSessions:        gwCfg.MaxSessions,
		OnReload: func() {
			if adminSrv != nil {
				adminSrv.RecordPolicyReload()
			}
		},
	})
	if err != nil {
		return err
	}
	defer func() { _ = vg.Close() }()

	if gwCfg.PolicyPath != "" && *watchInterval > 0 {
		go vg.WatchPolicyFile(ctx, gwCfg.PolicyPath, *watchInterval)
	}
	if adminSrv != nil {
		adminSrv.OnReload = func() error { return vg.ReloadPolicy(gwCfg.PolicyPath) }
		aAddr := *adminAddr
		go func() { _ = adminSrv.ListenAndServe(ctx, aAddr) }()
	}

	srv := &http.Server{
		Addr:              listen,
		Handler:           vg,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "mcp-guard gateway listening on http://%s (%d upstreams)\n", listen, len(backends))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func runApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	addr := fs.String("addr", "http://127.0.0.1:18090", "HITL approval server base URL")
	token := fs.String("token", "", "bearer token for HITL server (defaults to MCP_GUARD_HITL_TOKEN)")
	allow := fs.Bool("allow", false, "approve the pending request")
	deny := fs.Bool("deny", false, "deny the pending request")
	comment := fs.String("comment", "", "optional operator comment")

	// Allow positional args (like <approval_id> or "list") before or after flags.
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if (a == "--addr" || a == "-addr" || a == "--token" || a == "-token" || a == "--comment" || a == "-comment") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	posArgs = append(posArgs, fs.Args()...)

	tok := resolveToken(*token, "MCP_GUARD_HITL_TOKEN")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if len(posArgs) == 0 || posArgs[0] == "list" {
		reqs, err := policy.ListRemoteApprovals(ctx, *addr, tok)
		if err != nil {
			return err
		}
		if len(reqs) == 0 {
			fmt.Println("No pending HITL approvals.")
			return nil
		}
		for _, req := range reqs {
			fmt.Printf("%s | server=%s tool=%s taint=%s rule=%s args=%s\n",
				req.ID, req.Server, req.Tool, req.Taint, req.Rule, string(req.Args))
		}
		return nil
	}

	if *allow == *deny {
		return errors.New("specify exactly one of --allow or --deny")
	}
	return policy.DecideRemoteApproval(ctx, *addr, tok, posArgs[0], *allow, *comment)
}

func runPolicyServer(args []string) error {
	fs := flag.NewFlagSet("policy-server", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "path to YAML policy file (required)")
	listenAddr := fs.String("listen", "127.0.0.1:18100", "HTTP listen address for decision API")
	authToken := fs.String("auth-token", "", "bearer token for /v1/* endpoints (defaults to MCP_GUARD_POLICY_TOKEN or random 256-bit token)")
	taintMode := fs.String("taint-mode", "", "optional override for defaults.taint_mode (binary | provenance)")
	classifierURL := fs.String("classifier-url", "", "optional prompt-injection classifier HTTP base URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *policyPath == "" {
		return errors.New("policy-server requires --policy <yaml>")
	}
	polCfg, err := policy.LoadConfig(*policyPath)
	if err != nil {
		return err
	}
	if *taintMode != "" {
		if *taintMode != "binary" && *taintMode != "provenance" {
			return fmt.Errorf("invalid --taint-mode %q (want binary or provenance)", *taintMode)
		}
		polCfg.Defaults.TaintMode = *taintMode
	}

	eng := policy.NewEngine(polCfg)
	clfURL := *classifierURL
	if clfURL == "" {
		clfURL = polCfg.Defaults.ClassifierURL
	}
	if clfURL != "" {
		eng.SuspiciousResponseHook = policy.NewClassifierClient(clfURL).CheckResponse
	}

	var redactor func(string) (string, bool)
	if polCfg.Secrets.RedactInResponse {
		broker := vault.NewBroker(polCfg.Secrets, nil)
		redactor = func(s string) (string, bool) {
			out, hits := broker.Redact(s)
			return out, len(hits) > 0
		}
	}

	srv := policy.NewDecisionServer(eng, redactor)
	if tok := resolveToken(*authToken, "MCP_GUARD_POLICY_TOKEN"); tok != "" {
		srv.AuthToken = tok
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if resolveToken(*authToken, "MCP_GUARD_POLICY_TOKEN") == "" {
		fmt.Fprintf(os.Stderr, "mcp-guard policy-server listening on http://%s (policy=%s taint_mode=%s token=%s)\n",
			*listenAddr, *policyPath, polCfg.Defaults.TaintMode, srv.AuthToken)
	} else {
		fmt.Fprintf(os.Stderr, "mcp-guard policy-server listening on http://%s (policy=%s taint_mode=%s auth=configured)\n",
			*listenAddr, *policyPath, polCfg.Defaults.TaintMode)
	}
	return srv.ListenAndServe(ctx, *listenAddr)
}

func resolveToken(flagVal, envKey string) string {
	if s := strings.TrimSpace(flagVal); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv(envKey))
}

func fetchUpstreamTools(ctx context.Context, mode, serverName, upstreamURL string, cmdArgs []string) ([]protocol.Tool, string, error) {
	switch strings.ToLower(mode) {
	case "stdio":
		if len(cmdArgs) == 0 {
			return nil, "", errors.New("stdio mode requires server command after --")
		}
		if serverName == "" {
			serverName = cmdArgs[0]
		}
		tools, err := fetchToolsStdio(ctx, cmdArgs)
		return tools, serverName, err
	case "http":
		if upstreamURL == "" {
			return nil, "", errors.New("http mode requires --upstream URL")
		}
		if serverName == "" {
			serverName = upstreamURL
		}
		tools, err := fetchToolsHTTP(ctx, upstreamURL)
		return tools, serverName, err
	default:
		return nil, "", fmt.Errorf("unsupported mode %q", mode)
	}
}

func fetchToolsStdio(ctx context.Context, cmdArgs []string) ([]protocol.Tool, error) {
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	inPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		_ = inPipe.Close()
		_ = cmd.Wait()
	}()

	reader := bufio.NewReaderSize(outPipe, 64*1024)
	send := func(payload string) error {
		_, wErr := io.WriteString(inPipe, payload+"\n")
		return wErr
	}

	if err := send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"mcp-guard","version":"0.1.0"}}}`); err != nil {
		return nil, err
	}
	if _, err := readNextResponseForID(reader, "1"); err != nil {
		return nil, fmt.Errorf("initialize handshake failed: %w", err)
	}
	if err := send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); err != nil {
		return nil, err
	}
	if err := send(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`); err != nil {
		return nil, err
	}
	listMsg, err := readNextResponseForID(reader, "2")
	if err != nil {
		return nil, fmt.Errorf("tools/list failed: %w", err)
	}
	if listMsg.Error != nil {
		return nil, listMsg.Error
	}
	var res protocol.ToolsListResult
	if err := json.Unmarshal(listMsg.Result, &res); err != nil {
		return nil, fmt.Errorf("decode tools/list result: %w", err)
	}
	return res.Tools, nil
}

func readNextResponseForID(r *bufio.Reader, idKey string) (*protocol.Message, error) {
	for {
		line, err := r.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if msg, decErr := protocol.DecodeMessage(trimmed); decErr == nil && msg.IDKey() == idKey {
				return msg, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

func fetchToolsHTTP(ctx context.Context, upstreamURL string) ([]protocol.Tool, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	post := func(sessionID, payload string) (*protocol.Message, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, strings.NewReader(payload))
		if err != nil {
			return nil, sessionID, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			req.Header.Set(protocol.HeaderMCPSessionID, sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, sessionID, err
		}
		defer func() { _ = resp.Body.Close() }()
		if s := resp.Header.Get(protocol.HeaderMCPSessionID); s != "" {
			sessionID = s
		}
		if resp.StatusCode >= 400 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return nil, sessionID, fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/event-stream") {
			br := bufio.NewReaderSize(resp.Body, 64*1024)
			for {
				line, rErr := br.ReadBytes('\n')
				trimmed := bytes.TrimSpace(line)
				if bytes.HasPrefix(trimmed, []byte("data:")) {
					raw := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
					if msg, dErr := protocol.DecodeMessage(raw); dErr == nil && msg.IsResponse() {
						return msg, sessionID, nil
					}
				}
				if rErr != nil {
					return nil, sessionID, rErr
				}
			}
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
		if err != nil {
			return nil, sessionID, err
		}
		if len(bytes.TrimSpace(body)) == 0 {
			return nil, sessionID, nil
		}
		msg, err := protocol.DecodeMessage(body)
		return msg, sessionID, err
	}

	_, sessID, err := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"mcp-guard","version":"0.1.0"}}}`)
	if err != nil {
		return nil, err
	}
	_, sessID, _ = post(sessID, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	listMsg, _, err := post(sessID, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
	if err != nil {
		return nil, err
	}
	if listMsg == nil {
		return nil, errors.New("empty response for tools/list")
	}
	if listMsg.Error != nil {
		return nil, listMsg.Error
	}
	var res protocol.ToolsListResult
	if err := json.Unmarshal(listMsg.Result, &res); err != nil {
		return nil, err
	}
	return res.Tools, nil
}

func loadToolsFromFile(path string) ([]protocol.Tool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var listRes protocol.ToolsListResult
	if err := json.Unmarshal(data, &listRes); err == nil && len(listRes.Tools) > 0 {
		return listRes.Tools, nil
	}
	var tools []protocol.Tool
	if err := json.Unmarshal(data, &tools); err != nil {
		return nil, fmt.Errorf("parse tools JSON %q: %w", path, err)
	}
	return tools, nil
}
