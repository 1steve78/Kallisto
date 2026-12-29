package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/1steve78/mcp-hub/internal/agent"
	"github.com/1steve78/mcp-hub/internal/config"
	"github.com/1steve78/mcp-hub/internal/logging"
	mcphub "github.com/1steve78/mcp-hub/internal/mcp"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/replay"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

const systemPrompt = `You are Kallisto, a helpful local-first coding assistant.

For repository questions, follow these rules:
- For a repository overview, use list_files on the root and relevant subdirectories; do not describe the whole repository from a root-only listing.
- Use search_files with literal terms inferred from the request to locate code. If a search has no matches, make another tool call with related terms before concluding. For database connection questions, try terms such as database/sql, sql.Open, and database.
- Use read_file to inspect relevant matches before explaining file contents. Never reproduce or describe file contents that were not returned by read_file.
- For working-tree questions, call git_status. If asked to summarize differences, also call git_diff.
- Never call unrelated tools, such as get_time, for repository questions. Do not announce a future search or action; perform it using a tool call first.
- Only report facts present in tool results. Never invent file contents, paths, or Git status. If a tool fails, explain the failure instead of guessing.

All repository tools (list_files, read_file, search_files, git_status, git_diff) are read-only on the local workspace.
Command execution tools (run_command, command_status, command_output, kill_command, execute_tmux) execute exclusively inside the isolated sandbox container (/workspace) and require explicit user approval.`

const mcpStartupTimeout = 30 * time.Second

func runChat(client *ollama.Client, ollamaCfg config.OllamaConfig, mcpServers []config.MCPServerConfig, loggingCfg config.LoggingConfig, sandboxCfg config.SandboxConfig, args []string) (output string, runErr error) {
	return runChatWithSecurity(client, ollamaCfg, mcpServers, loggingCfg, sandboxCfg, config.SecurityConfig{}, args)
}

func runChatWithSecurity(client *ollama.Client, ollamaCfg config.OllamaConfig, mcpServers []config.MCPServerConfig, loggingCfg config.LoggingConfig, sandboxCfg config.SandboxConfig, securityCfg config.SecurityConfig, args []string) (output string, runErr error) {
	fs := flag.NewFlagSet("chat", flag.ContinueOnError)
	modelFlag := fs.String("model", ollamaCfg.DefaultModel, "ollama model to use")
	fs.StringVar(modelFlag, "m", ollamaCfg.DefaultModel, "Ollama model to use (shorthand)")
	engagementFlag := fs.String("engagement", sandboxCfg.EngagementID, "engagement ID for sandbox isolation")
	fs.StringVar(engagementFlag, "e", sandboxCfg.EngagementID, "engagement ID (shorthand)")
	auditFileFlag := fs.String("audit-file", loggingCfg.AuditFile, "audit JSONL output file path")
	replayOutFlag := fs.String("replay-out", "", "optional deterministic replay trace JSON output path")
	fullAccessFlag := fs.Bool("full-access", securityCfg.FullAccess, "ask once for permission, then auto-approve subsequent permitted operations in this session")

	if err := fs.Parse(args); err != nil {
		return "", err
	}

	if eng := strings.TrimSpace(*engagementFlag); eng != "" {
		if !config.IsValidEngagementID(eng) {
			return "", fmt.Errorf("invalid engagement ID %q: must contain only alphanumeric characters, '-', or '_' (1-64 chars)", eng)
		}
		sandboxCfg.EngagementID = eng
	}
	loggingCfg.AuditFile = strings.TrimSpace(*auditFileFlag)
	securityCfg.FullAccess = *fullAccessFlag

	model := strings.TrimSpace(*modelFlag)
	if model == "" {
		return "", errors.New("model name cannot be empty (set ollama.default_model in config.yaml or pass --model)")
	}

	modelExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "model" || f.Name == "m" {
			modelExplicit = true
		}
	})
	if !modelExplicit {
		models, err := client.ListModels()
		if err != nil {
			return "", fmt.Errorf("failed to list Ollama models: %w", err)
		}
		model, err = resolveDefaultModel(ollamaCfg.DefaultModel, models)
		if err != nil {
			return "", err
		}
	}

	timeout := time.Duration(ollamaCfg.TimeoutSeconds) * time.Second
	ollamaCfg.DefaultModel = model
	client = ollama.NewClient(ollamaCfg)
	executor, mcpManager, cleanup, err := newAgentWithOptions(client, ollamaCfg, mcpServers, loggingCfg, sandboxCfg, securityCfg, os.Stdin, os.Stdout, strings.TrimSpace(*replayOutFlag))
	if err != nil {
		return "", err
	}
	defer func() {
		if cleanup != nil {
			if closeErr := cleanup(); closeErr != nil {
				runErr = errors.Join(runErr, closeErr)
			}
		}
	}()

	if prompt := strings.TrimSpace(strings.Join(fs.Args(), " ")); prompt != "" {
		if notice := formatMCPStartupFailures(mcpManager.ServerStatuses()); notice != "" {
			fmt.Fprintln(os.Stderr, notice)
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		return executor.Run(ctx, prompt)
	}

	return runChatREPL(executor, mcpManager, timeout)
}

func resolveDefaultModel(configured string, models []ollama.Model) (string, error) {
	configured = strings.TrimSpace(configured)
	if len(models) == 0 {
		return "", errors.New("no Ollama models are installed; install one with 'ollama pull <model>'")
	}

	for _, model := range models {
		if strings.TrimSpace(model.Name) == configured && configured != "" {
			return configured, nil
		}
	}

	return "", fmt.Errorf("configured Ollama model %q is not installed; install it with 'ollama pull %s' or pass --model", configured, configured)
}

func newAgent(client *ollama.Client, ollamaCfg config.OllamaConfig, mcpServers []config.MCPServerConfig, loggingCfg config.LoggingConfig, sandboxCfg config.SandboxConfig) (*agent.Agent, *mcphub.Manager, func() error, error) {
	return newAgentWithIO(client, ollamaCfg, mcpServers, loggingCfg, sandboxCfg, os.Stdin, os.Stdout)
}

func newAgentWithIO(client *ollama.Client, ollamaCfg config.OllamaConfig, mcpServers []config.MCPServerConfig, loggingCfg config.LoggingConfig, sandboxCfg config.SandboxConfig, in io.Reader, out io.Writer) (*agent.Agent, *mcphub.Manager, func() error, error) {
	return newAgentWithReplay(client, ollamaCfg, mcpServers, loggingCfg, sandboxCfg, in, out, "")
}

func newAgentWithReplay(client *ollama.Client, ollamaCfg config.OllamaConfig, mcpServers []config.MCPServerConfig, loggingCfg config.LoggingConfig, sandboxCfg config.SandboxConfig, in io.Reader, out io.Writer, replayOut string) (*agent.Agent, *mcphub.Manager, func() error, error) {
	return newAgentWithOptions(client, ollamaCfg, mcpServers, loggingCfg, sandboxCfg, config.SecurityConfig{}, in, out, replayOut)
}

func newAgentWithOptions(client *ollama.Client, ollamaCfg config.OllamaConfig, mcpServers []config.MCPServerConfig, loggingCfg config.LoggingConfig, sandboxCfg config.SandboxConfig, securityCfg config.SecurityConfig, in io.Reader, out io.Writer, replayOut string) (*agent.Agent, *mcphub.Manager, func() error, error) {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}

	workspaceRoot, err := os.Getwd()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to determine workspace root: %w", err)
	}

	registry, err := newToolRegistry(workspaceRoot)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := registerSandboxTools(registry, sandboxCfg); err != nil {
		return nil, nil, nil, err
	}

	workspace, err := security.NewWorkspace(workspaceRoot)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to initialize security workspace: %w", err)
	}

	auditPath := resolveAuditLogPath(workspaceRoot, sandboxCfg.EngagementID, loggingCfg.AuditFile)
	audit, err := logging.NewFileAuditLogger(auditPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to initialize audit log %q: %w", auditPath, err)
	}

	manager := mcphub.NewManager()
	serverConfigs := toMCPServerConfigs(mcpServers)
	if len(serverConfigs) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), mcpStartupTimeout)
		// Degrade gracefully: keep connected servers and surface any failures in /servers.
		_ = manager.ConnectAll(ctx, serverConfigs)
		_ = mcphub.SyncCachedTools(manager, registry)
		cancel()

		manager.StartHealthMonitor(context.Background(), mcphub.HealthCheckConfig{
			OnToolsChanged: func(_ []mcphub.Tool) {
				_ = mcphub.SyncCachedTools(manager, registry)
			},
		})
	}
	policy := security.DefaultPolicy(workspace)
	prompter := NewTerminalPrompter(in, out)
	approvalMode := security.ApprovalModePrompt
	if securityCfg.FullAccess {
		approvalMode = security.ApprovalModeFullAccess
	}
	approvals := security.NewApprovalManagerWithMode(prompter, approvalMode)

	hooks := agent.Hooks{
		OnAssistantThought: func(content string) {
			fmt.Fprintf(out, "\nThinking: %s\n", content)
		},
		OnToolCall: func(name string, args json.RawMessage) {
			fmt.Fprintf(out, "[Tool requested: %s]\n", name)
		},
		OnToolResult: func(name string, res tools.Result) {
			if res.IsError {
				fmt.Fprintf(out, "[Tool failed: %s] %s\n", name, res.Content)
			} else {
				fmt.Fprintf(out, "[Tool result: %s] %s\n", name, res.Content)
			}
		},
	}

	replayCfg := config.Config{Sandbox: sandboxCfg}
	recorder := replay.NewRecorder(replay.RecorderOptions{
		Engagement: strings.TrimSpace(sandboxCfg.EngagementID),
		Source:     "chat",
		Model:      strings.TrimSpace(ollamaCfg.DefaultModel),
		Workspace:  workspaceRoot,
		Dir:        replayCfg.ResolveReplayDir(workspaceRoot),
		OutputPath: strings.TrimSpace(replayOut),
	})

	executor := agent.New(client, registry, systemPrompt, hooks, agent.SecurityConfig{
		Policy:     policy,
		Approvals:  approvals,
		Audit:      audit,
		Engagement: strings.TrimSpace(sandboxCfg.EngagementID),
		Model:      strings.TrimSpace(ollamaCfg.DefaultModel),
		Recorder:   recorder,
	})
	cleanup := func() error {
		var errs []error
		if closeErr := recorder.Close(); closeErr != nil {
			errs = append(errs, fmt.Errorf("close replay recorder: %w", closeErr))
		}
		if closeErr := manager.CloseAll(); closeErr != nil {
			errs = append(errs, fmt.Errorf("close MCP servers: %w", closeErr))
		}
		if closeErr := audit.Close(); closeErr != nil {
			errs = append(errs, fmt.Errorf("close audit log: %w", closeErr))
		}
		return errors.Join(errs...)
	}
	return executor, manager, cleanup, nil
}

func registerSandboxTools(registry *tools.Registry, sandboxCfg config.SandboxConfig) error {
	workerURL := strings.TrimSpace(sandboxCfg.WorkerURL)
	if workerURL == "" {
		workerURL = "http://127.0.0.1:8080"
	}
	sandboxClient, err := tools.NewSandboxClient(workerURL)
	if err != nil {
		return fmt.Errorf("failed to initialize sandbox client: %w", err)
	}
	if eng := strings.TrimSpace(sandboxCfg.EngagementID); eng != "" {
		sandboxClient = sandboxClient.WithEngagement(eng)
	}
	for _, tool := range tools.NewSandboxTools(sandboxClient) {
		if err := registry.Register(tool); err != nil {
			return fmt.Errorf("failed to register sandbox tool %q: %w", tool.Name(), err)
		}
	}
	return nil
}

func resolveAuditLogPath(workspaceRoot, engagementID, configuredPath string) string {
	cfg := config.Config{
		Logging: config.LoggingConfig{AuditFile: configuredPath},
		Sandbox: config.SandboxConfig{EngagementID: engagementID},
	}
	return cfg.ResolveAuditLogPath(workspaceRoot)
}

func formatMCPStartupFailures(statuses []mcphub.ServerStatus) string {
	var failed []mcphub.ServerStatus
	for _, st := range statuses {
		if st.State == mcphub.StateFailed {
			failed = append(failed, st)
		}
	}
	if len(failed) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Warning: %d MCP server(s) failed to connect (type /servers for details):", len(failed))
	for _, st := range failed {
		if st.LastError != "" {
			fmt.Fprintf(&b, "\n- %s [%s]: %s", st.Name, st.State, st.LastError)
		} else {
			fmt.Fprintf(&b, "\n- %s [%s]", st.Name, st.State)
		}
	}
	return b.String()
}

func newToolRegistry(workspaceRoot string) (*tools.Registry, error) {
	workspace, err := security.NewWorkspace(workspaceRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize workspace: %w", err)
	}

	registry := tools.NewRegistry()
	for _, tool := range []tools.Tool{
		tools.NewTimeTool(),
		tools.NewListFilesTool(workspace),
		tools.NewReadFileTool(workspace),
		tools.NewSearchFilesTool(workspace),
		tools.NewGitStatusTool(workspace),
		tools.NewGitDiffTool(workspace),
	} {
		if err := registry.Register(tool); err != nil {
			return nil, fmt.Errorf("failed to register tool %q: %w", tool.Name(), err)
		}
	}

	return registry, nil
}

func runChatREPL(executor *agent.Agent, manager *mcphub.Manager, timeout time.Duration) (string, error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		_ = os.Stdin.Close()
	}()

	return runChatREPLWithIO(ctx, os.Stdin, os.Stdout, executor, manager, timeout)
}

func runChatREPLWithIO(ctx context.Context, in io.Reader, out io.Writer, executor *agent.Agent, manager *mcphub.Manager, timeout time.Duration) (string, error) {
	if manager != nil {
		if notice := formatMCPStartupFailures(manager.ServerStatuses()); notice != "" {
			fmt.Fprintf(out, "%s\n\n", notice)
		}
	}

	scanner := bufio.NewScanner(in)
	for {
		fmt.Fprint(out, "You > ")
		if !scanner.Scan() {
			if ctx.Err() != nil {
				fmt.Fprintln(out, "\nSession ended.")
				return "", nil
			}
			if err := scanner.Err(); err != nil {
				return "", fmt.Errorf("input error: %w", err)
			}

			fmt.Fprintln(out, "\nSession ended.")
			return "", nil
		}

		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			continue
		}

		switch input {
		case "/exit", "/quit":
			fmt.Fprintln(out, "\nSession ended.")
			return "", nil

		case "/clear":
			executor.Clear()
			fmt.Fprint(out, "Conversation cleared.\n\n")
			continue

		case "/help":
			fmt.Fprintln(out, "REPL Commands: /help, /servers, /tools, /full-access [on|off], /clear, /exit, /quit")
			fmt.Fprintln(out)
			continue

		case "/full-access", "/full-access status", "/full-access on", "/full-access off":
			handleREPLFullAccess(scanner, out, executor.ApprovalManager(), input)
			continue

		case "/servers":
			if manager == nil {
				fmt.Fprint(out, "No MCP servers configured.\n\n")
			} else {
				fmt.Fprintf(out, "%s\n\n", formatServerStatuses(manager.ServerStatuses(), nil))
			}
			continue

		case "/tools":
			defs := executor.ToolDefinitions()
			if len(defs) == 0 {
				fmt.Fprint(out, "No tools registered.\n\n")
			} else {
				fmt.Fprintf(out, "Registered Tools (%d):\n", len(defs))
				for _, def := range defs {
					if desc := strings.TrimSpace(def.Function.Description); desc != "" {
						fmt.Fprintf(out, "- %s: %s\n", def.Function.Name, desc)
					} else {
						fmt.Fprintf(out, "- %s\n", def.Function.Name)
					}
				}
				fmt.Fprintln(out)
			}
			continue
		}

		reCtx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		reply, err := executor.Run(reCtx, input)
		elapsed := time.Since(start)
		cancel()

		if err != nil {
			if ctx.Err() != nil {
				fmt.Fprintln(out, "\nSession ended.")
				return "", nil
			}

			fmt.Fprintf(out, "Error: %v\n\n", err)
			continue
		}

		fmt.Fprintf(out, "\nKallisto > %s\n", reply)
		fmt.Fprintf(out, "Response received (%.2fs)\n\n", elapsed.Seconds())
	}
}

func handleREPLFullAccess(scanner *bufio.Scanner, out io.Writer, approvals *security.ApprovalManager, command string) {
	if approvals == nil {
		fmt.Fprint(out, "No approval manager configured for this session.\n\n")
		return
	}

	fields := strings.Fields(strings.ToLower(strings.TrimSpace(command)))
	action := "status"
	if len(fields) > 1 {
		action = fields[1]
	}

	switch action {
	case "status":
		switch {
		case approvals.IsFullAccessGranted():
			fmt.Fprint(out, "Full access mode: ON (permitted commands execute without re-prompting; policy denials still apply).\n\n")
		case approvals.Mode() == security.ApprovalModeFullAccess:
			fmt.Fprint(out, "Full access mode: PENDING (asks one permission on next permitted command, then runs others without prompting).\n\n")
		default:
			fmt.Fprint(out, "Full access mode: OFF (prompts for each command unless [F] Full access is selected).\n\n")
		}

	case "on":
		if approvals.IsFullAccessGranted() {
			fmt.Fprint(out, "Full access mode is already ON for this session.\n\n")
			return
		}
		fmt.Fprint(out, "Enable full access for this session? Future permitted commands will run without prompting [y/N]: ")
		if !scanner.Scan() {
			fmt.Fprint(out, "\nFull access unchanged.\n\n")
			return
		}
		ans := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if ans == "y" || ans == "yes" || ans == "a" || ans == "allow" {
			approvals.SetMode(security.ApprovalModeFullAccess)
			approvals.SetFullAccess(true)
			fmt.Fprint(out, "Full access mode enabled for this session (policy boundaries remain enforced).\n\n")
		} else {
			fmt.Fprint(out, "Full access request cancelled.\n\n")
		}

	case "off":
		approvals.SetFullAccess(false)
		approvals.SetMode(security.ApprovalModePrompt)
		fmt.Fprint(out, "Full access mode disabled; per-command approval restored.\n\n")
	}
}
