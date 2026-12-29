package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/1steve78/mcp-hub/internal/agent"
	"github.com/1steve78/mcp-hub/internal/config"
	"github.com/1steve78/mcp-hub/internal/logging"
	mcphub "github.com/1steve78/mcp-hub/internal/mcp"
	"github.com/1steve78/mcp-hub/internal/replay"
	"github.com/1steve78/mcp-hub/internal/security"
)

func runMCPCommand(cfg *config.Config, args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("usage: mcp-hub mcp serve [--engagement <id>] [--workspace <path>] [--sandbox-url <url>] [--audit-file <path>] [--full-access]")
	}

	switch args[0] {
	case "serve":
		return "", runMCPServe(cfg, args[1:])
	default:
		return "", fmt.Errorf("unknown mcp subcommand %q (expected 'serve')", args[0])
	}
}

func runMCPServe(cfg *config.Config, args []string) (serveErr error) {
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	engagementFlag := fs.String("engagement", cfg.Sandbox.EngagementID, "engagement ID for /workspace/engagement-<id> isolation")
	fs.StringVar(engagementFlag, "e", cfg.Sandbox.EngagementID, "engagement ID (shorthand)")
	workspaceFlag := fs.String("workspace", "", "optional host workspace directory override")
	sandboxURLFlag := fs.String("sandbox-url", cfg.Sandbox.WorkerURL, "sandbox worker base URL")
	auditFileFlag := fs.String("audit-file", cfg.Logging.AuditFile, "audit JSONL output file path")
	replayOutFlag := fs.String("replay-out", "", "optional deterministic replay trace JSON output path")
	fullAccessFlag := fs.Bool("full-access", cfg.Security.FullAccess, "ask once for permission, then auto-approve subsequent permitted operations in this session")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments for mcp serve: %s", strings.Join(fs.Args(), " "))
	}

	engagementID := strings.TrimSpace(*engagementFlag)
	if engagementID == "" {
		engagementID = "default"
	}
	if !config.IsValidEngagementID(engagementID) {
		return fmt.Errorf("invalid engagement ID %q: must contain only alphanumeric characters, '-', or '_' (1-64 chars)", engagementID)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}

	scopedCfg := *cfg
	scopedCfg.Sandbox.EngagementID = engagementID
	scopedCfg.Sandbox.WorkerURL = strings.TrimSpace(*sandboxURLFlag)
	if trimmedWS := strings.TrimSpace(*workspaceFlag); trimmedWS != "" {
		scopedCfg.Sandbox.WorkspacePath = trimmedWS
	}
	if err := scopedCfg.Validate(); err != nil {
		return fmt.Errorf("invalid mcp serve configuration: %w", err)
	}

	hostWorkspace := scopedCfg.ResolveSandboxWorkspacePath(cwd)
	if !filepath.IsAbs(hostWorkspace) {
		hostWorkspace = filepath.Join(cwd, hostWorkspace)
	}
	if err := os.MkdirAll(hostWorkspace, 0o750); err != nil {
		return fmt.Errorf("initialize engagement workspace %q: %w", hostWorkspace, err)
	}

	ws, err := security.NewWorkspace(hostWorkspace)
	if err != nil {
		return fmt.Errorf("initialize security workspace: %w", err)
	}

	registry, err := newToolRegistry(ws.Root())
	if err != nil {
		return err
	}
	if err := registerSandboxTools(registry, scopedCfg.Sandbox); err != nil {
		return err
	}

	auditPath := resolveAuditLogPath(cwd, engagementID, *auditFileFlag)
	audit, err := logging.NewFileAuditLogger(auditPath)
	if err != nil {
		return fmt.Errorf("initialize audit log %q: %w", auditPath, err)
	}
	defer func() {
		if closeErr := audit.Close(); closeErr != nil {
			serveErr = errors.Join(serveErr, fmt.Errorf("close audit log: %w", closeErr))
		}
	}()

	replayDir := scopedCfg.ResolveReplayDir(cwd)
	recorder := replay.NewRecorder(replay.RecorderOptions{
		Engagement: engagementID,
		Source:     "mcp_serve",
		Workspace:  ws.Root(),
		Dir:        replayDir,
		OutputPath: strings.TrimSpace(*replayOutFlag),
	})
	defer func() {
		if closeErr := recorder.Close(); closeErr != nil {
			serveErr = errors.Join(serveErr, fmt.Errorf("close replay trace: %w", closeErr))
		}
	}()

	ttyFallback, closeTTY := openControllingTTYPrompter()
	defer func() {
		if closeTTY != nil {
			_ = closeTTY()
		}
	}()

	prompter := mcphub.NewMCPApprovalPrompter(ttyFallback)
	approvalMode := security.ApprovalModePrompt
	if *fullAccessFlag {
		approvalMode = security.ApprovalModeFullAccess
	}
	approvals := security.NewApprovalManagerWithMode(prompter, approvalMode)
	policy := security.DefaultPolicy(ws)

	runner := agent.NewToolRunner(registry, agent.SecurityConfig{
		Policy:     policy,
		Approvals:  approvals,
		Audit:      audit,
		Engagement: engagementID,
		Recorder:   recorder,
	})

	server, err := mcphub.NewServer(scopedCfg.App.Name, scopedCfg.App.Version, registry, runner)
	if err != nil {
		return fmt.Errorf("initialize MCP server: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return mcphub.ServeStdio(ctx, server)
}

// openControllingTTYPrompter opens the OS controlling terminal directly (never os.Stdin/os.Stdout)
// so stdio JSON-RPC framing cannot be corrupted by terminal approval prompts.
func openControllingTTYPrompter() (security.ApprovalPrompter, func() error) {
	var inPath, outPath string
	if runtime.GOOS == "windows" {
		inPath = "CONIN$"
		outPath = "CONOUT$"
	} else {
		inPath = "/dev/tty"
		outPath = "/dev/tty"
	}

	inFile, err := os.Open(inPath)
	if err != nil {
		return nil, nil
	}
	outFile, err := os.OpenFile(outPath, os.O_WRONLY, 0)
	if err != nil {
		_ = inFile.Close()
		return nil, nil
	}

	closer := func() error {
		return errors.Join(closeIfNotNil(inFile), closeIfNotNil(outFile))
	}
	return NewTerminalPrompter(inFile, outFile), closer
}

func closeIfNotNil(c io.Closer) error {
	if c == nil {
		return nil
	}
	return c.Close()
}
