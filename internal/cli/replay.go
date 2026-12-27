package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/1steve78/mcp-hub/internal/config"
	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/replay"
	"github.com/1steve78/mcp-hub/internal/security"
)

func runReplayCommand(cfg *config.Config, args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("usage: mcp-hub replay <run|diff|show|list> [flags] [args]")
	}

	switch args[0] {
	case "run":
		return runReplayExec(cfg, args[1:])
	case "diff":
		return runReplayDiff(args[1:])
	case "show":
		return runReplayShow(args[1:])
	case "list":
		return runReplayList(cfg, args[1:])
	default:
		return "", fmt.Errorf("unknown replay subcommand %q (expected 'run', 'diff', 'show', or 'list')", args[0])
	}
}

func runReplayExec(cfg *config.Config, args []string) (string, error) {
	fs := flag.NewFlagSet("replay run", flag.ContinueOnError)
	modeFlag := fs.String("mode", string(replay.ModeStub), "replay mode: 'stub' (offline deterministic) or 'live' (pinned model/approvals, live tools)")
	engagementFlag := fs.String("engagement", "", "engagement ID override for live mode and audit log scoping")
	fs.StringVar(engagementFlag, "e", "", "engagement ID (shorthand)")
	sandboxURLFlag := fs.String("sandbox-url", cfg.Sandbox.WorkerURL, "sandbox worker base URL for live mode")
	recordFlag := fs.String("record", "", "optional path to save the replayed trace JSON")
	jsonFlag := fs.Bool("json", false, "output replay report as JSON")
	allowDriftFlag := fs.Bool("allow-drift", false, "exit 0 even when diffs are detected (useful with --mode=live)")
	timeoutFlag := fs.Duration("timeout", 60*time.Second, "replay execution timeout")

	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 1 {
		return "", errors.New("usage: mcp-hub replay run [--mode stub|live] [--record <path>] [--json] <trace.json>")
	}
	if *timeoutFlag <= 0 {
		return "", errors.New("--timeout must be greater than 0")
	}

	mode := replay.ReplayMode(strings.ToLower(strings.TrimSpace(*modeFlag)))
	if mode != replay.ModeStub && mode != replay.ModeLive {
		return "", fmt.Errorf("invalid --mode %q (expected 'stub' or 'live')", *modeFlag)
	}

	trace, err := replay.LoadTrace(fs.Arg(0))
	if err != nil {
		return "", err
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("determine working directory: %w", err)
	}

	engagementID := strings.TrimSpace(*engagementFlag)
	if engagementID == "" {
		engagementID = strings.TrimSpace(trace.Engagement)
	}
	if engagementID == "" {
		engagementID = cfg.Sandbox.EngagementID
	}
	if !config.IsValidEngagementID(engagementID) {
		return "", fmt.Errorf("invalid engagement ID %q", engagementID)
	}

	opts := replay.ReplayOptions{
		Mode:           mode,
		SaveOutputPath: strings.TrimSpace(*recordFlag),
	}

	if mode == replay.ModeLive {
		scopedCfg := *cfg
		scopedCfg.Sandbox.EngagementID = engagementID
		scopedCfg.Sandbox.WorkerURL = strings.TrimSpace(*sandboxURLFlag)
		if err := scopedCfg.Validate(); err != nil {
			return "", fmt.Errorf("invalid live replay config: %w", err)
		}

		hostWS := scopedCfg.ResolveSandboxWorkspacePath(cwd)
		if err := os.MkdirAll(hostWS, 0o750); err != nil {
			return "", fmt.Errorf("prepare live replay workspace %q: %w", hostWS, err)
		}
		ws, err := security.NewWorkspace(hostWS)
		if err != nil {
			return "", fmt.Errorf("initialize live replay workspace: %w", err)
		}
		reg, err := newToolRegistry(ws.Root())
		if err != nil {
			return "", err
		}
		if err := registerSandboxTools(reg, scopedCfg.Sandbox); err != nil {
			return "", err
		}

		auditPath := resolveAuditLogPath(cwd, engagementID, scopedCfg.Logging.AuditFile)
		audit, err := logging.NewFileAuditLogger(auditPath)
		if err != nil {
			return "", fmt.Errorf("initialize audit log %q: %w", auditPath, err)
		}
		defer func() { _ = audit.Close() }()

		opts.Workspace = ws
		opts.Registry = reg
		opts.Audit = audit
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	report, err := replay.Replay(ctx, trace, opts)
	if err != nil {
		return "", err
	}

	var rendered string
	if *jsonFlag {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshal replay report: %w", err)
		}
		rendered = string(raw)
	} else {
		rendered = formatReplayReport(report)
	}

	if !report.Passed && !*allowDriftFlag {
		return rendered, fmt.Errorf("replay detected %d difference(s)", len(report.Diff.Diffs))
	}
	return rendered, nil
}

func runReplayDiff(args []string) (string, error) {
	fs := flag.NewFlagSet("replay diff", flag.ContinueOnError)
	jsonFlag := fs.Bool("json", false, "output diff as JSON")
	allowDriftFlag := fs.Bool("allow-drift", false, "exit 0 even when diffs are detected")

	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 2 {
		return "", errors.New("usage: mcp-hub replay diff [--json] <expected.json> <actual.json>")
	}

	expected, err := replay.LoadTrace(fs.Arg(0))
	if err != nil {
		return "", err
	}
	actual, err := replay.LoadTrace(fs.Arg(1))
	if err != nil {
		return "", err
	}

	diff := replay.DiffTraces(expected, actual)
	var rendered string
	if *jsonFlag {
		raw, err := json.MarshalIndent(diff, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshal diff result: %w", err)
		}
		rendered = string(raw)
	} else {
		rendered = replay.FormatDiff(diff)
	}

	if !diff.Identical && !*allowDriftFlag {
		return rendered, fmt.Errorf("traces diverged (%d difference(s))", len(diff.Diffs))
	}
	return rendered, nil
}

func runReplayShow(args []string) (string, error) {
	fs := flag.NewFlagSet("replay show", flag.ContinueOnError)
	jsonFlag := fs.Bool("json", false, "output raw trace JSON")

	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() != 1 {
		return "", errors.New("usage: mcp-hub replay show [--json] <trace.json>")
	}

	trace, err := replay.LoadTrace(fs.Arg(0))
	if err != nil {
		return "", err
	}
	if *jsonFlag {
		raw, err := json.MarshalIndent(trace, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshal trace JSON: %w", err)
		}
		return string(raw), nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Trace: %s (source=%s engagement=%s model=%s)\n", trace.RunID, trace.Source, trace.Engagement, trace.Model)
	fmt.Fprintf(&b, "Recorded: %s\n", trace.RecordedAt.Format(time.RFC3339))
	if trace.UserPrompt != "" {
		fmt.Fprintf(&b, "Prompt:   %s\n", trace.UserPrompt)
	}
	fmt.Fprintf(&b, "Events (%d):\n", len(trace.Events))
	for _, ev := range trace.Events {
		switch ev.Kind {
		case replay.EventKindModelResponse:
			calls := 0
			if ev.ModelMessage != nil {
				calls = len(ev.ModelMessage.ToolCalls)
			}
			fmt.Fprintf(&b, "  #%d [model_response] iter=%d tool_calls=%d\n", ev.Seq, ev.Iteration, calls)
		case replay.EventKindToolExecution:
			fmt.Fprintf(&b, "  #%d [tool_execution] %s args=%s policy=%s approval=%s exec=%s\n",
				ev.Seq, ev.ToolName, replay.CanonicalJSON(ev.Arguments), ev.PolicyDecision, ev.Approval, ev.Execution)
		}
	}
	if trace.FinalReply != "" {
		fmt.Fprintf(&b, "Final Reply: %s\n", trace.FinalReply)
	}
	if trace.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", trace.Error)
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

func runReplayList(cfg *config.Config, args []string) (string, error) {
	fs := flag.NewFlagSet("replay list", flag.ContinueOnError)
	engagementFlag := fs.String("engagement", cfg.Sandbox.EngagementID, "engagement ID")
	fs.StringVar(engagementFlag, "e", cfg.Sandbox.EngagementID, "engagement ID (shorthand)")
	jsonFlag := fs.Bool("json", false, "output trace summaries as JSON")

	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected arguments for replay list: %s", strings.Join(fs.Args(), " "))
	}

	eng := strings.TrimSpace(*engagementFlag)
	if eng == "" {
		eng = "default"
	}
	if !config.IsValidEngagementID(eng) {
		return "", fmt.Errorf("invalid engagement ID %q", eng)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("determine working directory: %w", err)
	}
	scoped := *cfg
	scoped.Sandbox.EngagementID = eng
	dir := scoped.ResolveReplayDir(cwd)

	summaries, err := replay.ListTraces(dir)
	if err != nil {
		return "", err
	}
	if *jsonFlag {
		raw, err := json.MarshalIndent(summaries, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshal trace list: %w", err)
		}
		return string(raw), nil
	}

	if len(summaries) == 0 {
		return fmt.Sprintf("No replay traces recorded for engagement %q in %s.", eng, filepath.Clean(dir)), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Replay Traces for engagement %q (%d):\n", eng, len(summaries))
	for _, s := range summaries {
		fmt.Fprintf(&b, "- %s (%s, source=%s, events=%d): %s\n",
			s.RunID, s.RecordedAt.Format(time.RFC3339), s.Source, s.EventCount, s.Path)
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

func formatReplayReport(report *replay.ReplayReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Replay Mode: %s\n", report.Mode)
	fmt.Fprintf(&b, "Engagement:  %s\n", report.Original.Engagement)
	fmt.Fprintln(&b, replay.FormatDiff(report.Diff))
	return strings.TrimRight(b.String(), "\n")
}
