package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	internalmcp "github.com/1steve78/mcp-hub/internal/mcp"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

type liveStubPrompter struct {
	decisions []security.ApprovalDecision
	requests  []security.ApprovalRequest
	idx       int
}

func (p *liveStubPrompter) PromptApproval(_ context.Context, req security.ApprovalRequest) (security.ApprovalDecision, error) {
	p.requests = append(p.requests, req)
	i := p.idx
	p.idx++
	if i < len(p.decisions) {
		return p.decisions[i], nil
	}
	return security.ApprovalDeny, nil
}

func TestLiveDockerMCPServeStage5EndToEnd(t *testing.T) {
	if os.Getenv("MCP_HUB_LIVE_DOCKER") != "1" {
		t.Skip("set MCP_HUB_LIVE_DOCKER=1 to run against live Docker sandbox worker")
	}

	workerURL := os.Getenv("MCP_HUB_SANDBOX_URL")
	if strings.TrimSpace(workerURL) == "" {
		workerURL = "http://127.0.0.1:8080"
	}

	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	if _, err := os.Stat(filepath.Join(repoRoot, "compose.yaml")); err != nil {
		t.Fatalf("expected repoRoot %q to contain compose.yaml: %v", repoRoot, err)
	}

	engAlphaDir := filepath.Join(repoRoot, "engagements", "engagement-alpha")
	if err := os.MkdirAll(engAlphaDir, 0o755); err != nil {
		t.Fatalf("create engagement-alpha dir: %v", err)
	}
	probeFile := filepath.Join(engAlphaDir, "stage5_live_probe.txt")
	deniedFile := filepath.Join(engAlphaDir, "stage5_denied.txt")
	_ = os.Remove(probeFile)
	_ = os.Remove(deniedFile)
	t.Cleanup(func() {
		_ = os.Remove(probeFile)
		_ = os.Remove(deniedFile)
	})

	binPath := filepath.Join(t.TempDir(), "mcp-hub-live-test.exe")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build mcp-hub failed: %v\n%s", err, string(out))
	}

	tempDir := t.TempDir()
	cfgPath := filepath.Join(tempDir, "config.yaml")
	cfgYAML := "app:\n  name: \"mcp-hub\"\n  version: \"0.1.0-test\"\nollama:\n  base_url: \"http://localhost:11434\"\n  default_model: \"qwen3:1.7b\"\n  timeout_seconds: 180\nsandbox:\n  worker_url: \"" + workerURL + "\"\n  engagement_id: \"default\"\n  timeout_seconds: 10\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	auditPath := filepath.Join(tempDir, "audit.jsonl")
	prompter := &liveStubPrompter{
		decisions: []security.ApprovalDecision{
			security.ApprovalAllow,
			security.ApprovalDeny,
		},
	}

	client := internalmcp.NewClient(internalmcp.ServerConfig{
		Name:     "self",
		Enabled:  true,
		Command:  binPath,
		Args:     []string{"--config", cfgPath, "mcp", "serve", "--engagement", "alpha", "--workspace", engAlphaDir, "--sandbox-url", workerURL, "--audit-file", auditPath},
		Prompter: prompter,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}
	defer func() { _ = client.Close() }()

	listed, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	if len(listed) < 5 {
		t.Fatalf("ListTools() count = %d, want >= 5", len(listed))
	}
	listedNames := make(map[string]bool, len(listed))
	for _, tl := range listed {
		listedNames[tl.Name] = true
	}
	for _, required := range []string{"read_file", "list_files", "run_command", "command_output", "command_status", "kill_command", "execute_tmux"} {
		if !listedNames[required] {
			t.Fatalf("ListTools() missing expected tool %q (got %#v)", required, listedNames)
		}
	}

	// 1. Approved run_command executes inside Docker /workspace/engagement-alpha.
	runRes, err := client.CallTool(ctx, "run_command", map[string]any{
		"command": "pwd && echo stage5_ok > stage5_live_probe.txt",
		"timeout": 10,
	})
	if err != nil || runRes == nil || runRes.IsError {
		t.Fatalf("approved run_command failed: res=%#v err=%v", runRes, err)
	}
	joined := strings.Join(runRes.Content, "\n")
	if !strings.Contains(joined, "/workspace/engagement-alpha") {
		t.Fatalf("expected sandbox pwd /workspace/engagement-alpha in output: %s", joined)
	}
	probeBytes, err := os.ReadFile(probeFile)
	if err != nil || !strings.Contains(string(probeBytes), "stage5_ok") {
		t.Fatalf("expected probe file on host mount %q with stage5_ok, got %q err=%v", probeFile, string(probeBytes), err)
	}
	if len(prompter.requests) != 1 || prompter.requests[0].ToolName != "run_command" {
		t.Fatalf("expected 1 approval prompt for run_command, got %#v", prompter.requests)
	}

	// 2. read_file executes locally without prompting.
	readRes, err := client.CallTool(ctx, "read_file", map[string]any{"path": "stage5_live_probe.txt"})
	if err != nil || readRes == nil || readRes.IsError {
		t.Fatalf("read_file failed: res=%#v err=%v", readRes, err)
	}
	if !strings.Contains(strings.Join(readRes.Content, "\n"), "stage5_ok") {
		t.Fatalf("read_file output = %#v, want stage5_ok", readRes.Content)
	}
	if len(prompter.requests) != 1 {
		t.Fatalf("read_file unexpectedly prompted (count=%d)", len(prompter.requests))
	}

	// 3. Denied run_command must not hit the sandbox worker.
	if _, err := client.CallTool(ctx, "run_command", map[string]any{
		"command": "echo denied_should_not_run > stage5_denied.txt",
		"timeout": 10,
	}); err == nil {
		t.Fatalf("expected error for denied run_command")
	}
	if _, err := os.Stat(deniedFile); !os.IsNotExist(err) {
		t.Fatalf("denied command wrote %q", deniedFile)
	}
	if len(prompter.requests) != 2 {
		t.Fatalf("expected 2 approval prompts after deny, got %d", len(prompter.requests))
	}

	// 4. Policy-blocked path escape must fail before prompting or hitting worker.
	if _, err := client.CallTool(ctx, "run_command", map[string]any{
		"command": "ls",
		"cwd":     "../../etc",
	}); err == nil {
		t.Fatalf("expected error for policy-blocked cwd traversal")
	}
	if len(prompter.requests) != 2 {
		t.Fatalf("policy-blocked call unexpectedly prompted (count=%d)", len(prompter.requests))
	}

	// Close client to trigger clean stdio server exit and flush audit log.
	if err := client.Close(); err != nil {
		t.Fatalf("client.Close() error = %v", err)
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log %q: %v", auditPath, err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditBytes)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 audit records, got %d:\n%s", len(lines), string(auditBytes))
	}

	expected := []struct {
		tool      string
		decision  string
		approval  string
		execution string
	}{
		{"run_command", "allowed", "user_approved", "success"},
		{"read_file", "allowed", "auto_allowed", "success"},
		{"run_command", "denied", "user_denied", "skipped"},
		{"run_command", "denied", "policy_blocked", "skipped"},
	}
	for i, want := range expected {
		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
			t.Fatalf("invalid audit JSON on line %d: %v (%s)", i, err, lines[i])
		}
		if rec["tool"] != want.tool || rec["decision"] != want.decision || rec["approval"] != want.approval || rec["execution"] != want.execution {
			t.Errorf("audit line %d = %v, want %+v", i, rec, want)
		}
	}
}

func TestLiveDockerMCPServeStage6TmuxEndToEnd(t *testing.T) {
	if os.Getenv("MCP_HUB_LIVE_DOCKER") != "1" {
		t.Skip("set MCP_HUB_LIVE_DOCKER=1 to run against live Docker sandbox worker")
	}

	workerURL := os.Getenv("MCP_HUB_SANDBOX_URL")
	if strings.TrimSpace(workerURL) == "" {
		workerURL = "http://127.0.0.1:8080"
	}

	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	if _, err := os.Stat(filepath.Join(repoRoot, "compose.yaml")); err != nil {
		t.Fatalf("expected repoRoot %q to contain compose.yaml: %v", repoRoot, err)
	}

	engAlphaDir := filepath.Join(repoRoot, "engagements", "engagement-alpha")
	if err := os.MkdirAll(engAlphaDir, 0o755); err != nil {
		t.Fatalf("create engagement-alpha dir: %v", err)
	}

	tempDir := t.TempDir()
	cfgPath := filepath.Join(tempDir, "config.yaml")
	cfgYAML := "app:\n  name: \"mcp-hub\"\n  version: \"0.1.0-test\"\nollama:\n  base_url: \"http://localhost:11434\"\n  default_model: \"qwen3:1.7b\"\n  timeout_seconds: 180\nsandbox:\n  worker_url: \"" + workerURL + "\"\n  engagement_id: \"default\"\n  timeout_seconds: 10\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	binPath := filepath.Join(tempDir, "mcp-hub-live-tmux.exe")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build mcp-hub failed: %v\n%s", err, string(out))
	}

	auditPath := filepath.Join(tempDir, "audit.jsonl")
	prompter := &liveStubPrompter{
		decisions: []security.ApprovalDecision{
			security.ApprovalAllow,
			security.ApprovalAllow,
			security.ApprovalAllow,
			security.ApprovalAllow,
			security.ApprovalAllow,
			security.ApprovalAllow,
		},
	}

	client := internalmcp.NewClient(internalmcp.ServerConfig{
		Name:     "self",
		Enabled:  true,
		Command:  binPath,
		Args:     []string{"--config", cfgPath, "mcp", "serve", "--engagement", "alpha", "--workspace", engAlphaDir, "--sandbox-url", workerURL, "--audit-file", auditPath},
		Prompter: prompter,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}
	defer func() { _ = client.Close() }()

	callTmux := func(args map[string]any) tools.SandboxTmuxResult {
		t.Helper()
		res, err := client.CallTool(ctx, "execute_tmux", args)
		if err != nil || res == nil || res.IsError {
			t.Fatalf("execute_tmux(%v) failed: res=%#v err=%v", args, res, err)
		}
		var out tools.SandboxTmuxResult
		if err := json.Unmarshal([]byte(strings.Join(res.Content, "\n")), &out); err != nil {
			t.Fatalf("decode SandboxTmuxResult: %v\nraw=%#v", err, res.Content)
		}
		return out
	}

	// 1. Stateful bash session creation + PS1 marker exit code 0 + engagement workspace confinement.
	r1 := callTmux(map[string]any{
		"session": "repl",
		"command": "export STAGE6_TOKEN=tmux_magic_42 && pwd",
		"timeout": 10,
	})
	if r1.Status != "completed" || !r1.PromptDetected || r1.ExitCode == nil || *r1.ExitCode != 0 || !strings.Contains(r1.Stdout, "/workspace/engagement-alpha") {
		t.Fatalf("step 1 unexpected result: %#v", r1)
	}

	// 2. Shell environment persists across calls + non-zero exit code is extracted from PS1 marker.
	r2 := callTmux(map[string]any{
		"session": "repl",
		"command": "echo tok=$STAGE6_TOKEN && false",
		"timeout": 10,
	})
	if r2.Status != "completed" || !r2.PromptDetected || r2.ExitCode == nil || *r2.ExitCode != 1 || !strings.Contains(r2.Stdout, "tok=tmux_magic_42") {
		t.Fatalf("step 2 unexpected result: %#v", r2)
	}

	// 3. Start an interactive prompt loop (no PS1 completion until quit): session stays alive.
	r3 := callTmux(map[string]any{
		"session": "repl",
		"command": `while IFS= read -r -p "repl> " line; do [ "$line" = quit ] && break; echo "got:$line"; done`,
		"timeout": 2,
	})
	if r3.Status != "running" || r3.PromptDetected || !r3.SessionAlive || !strings.Contains(r3.Stdout, "repl>") {
		t.Fatalf("step 3 unexpected result: %#v", r3)
	}

	// 4. Interactive input via is_input=true returns incremental output cleanly without hitting full timeout.
	r4 := callTmux(map[string]any{
		"session":  "repl",
		"command":  "alpha_cmd",
		"is_input": true,
		"timeout":  5,
	})
	if r4.Status != "running" || r4.PromptDetected || !r4.SessionAlive || !strings.Contains(r4.Stdout, "got:alpha_cmd") {
		t.Fatalf("step 4 unexpected result: %#v", r4)
	}

	// 5. Exit interactive REPL back to bash and catch PS1 marker completion.
	r5 := callTmux(map[string]any{
		"session":  "repl",
		"command":  "quit",
		"is_input": true,
		"timeout":  5,
	})
	if r5.Status != "completed" || !r5.PromptDetected || r5.ExitCode == nil || *r5.ExitCode != 0 || !r5.SessionAlive {
		t.Fatalf("step 5 unexpected result: %#v", r5)
	}

	// 6. Policy rejects cwd escape before prompting or sending input.
	if _, err := client.CallTool(ctx, "execute_tmux", map[string]any{
		"session": "repl",
		"command": "ls",
		"cwd":     "../../etc",
	}); err == nil {
		t.Fatalf("expected error for escaping execute_tmux cwd")
	}
	if len(prompter.requests) != 5 {
		t.Fatalf("expected 5 approval prompts before close, got %d", len(prompter.requests))
	}

	// 7. Close tmux session cleanly.
	r6 := callTmux(map[string]any{
		"session": "repl",
		"close":   true,
	})
	if r6.Status != "closed" || r6.SessionAlive {
		t.Fatalf("step 7 close unexpected result: %#v", r6)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("client.Close() error = %v", err)
	}

	// Confirm GET /tmux/sessions shows no lingering sessions for engagement alpha.
	resp, err := http.Get(strings.TrimRight(workerURL, "/") + "/tmux/sessions?engagement=alpha")
	if err != nil {
		t.Fatalf("GET /tmux/sessions failed: %v", err)
	}
	defer resp.Body.Close()
	var listBody struct {
		Sessions []any `json:"sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listBody); err != nil || len(listBody.Sessions) != 0 {
		t.Fatalf("expected 0 remaining tmux sessions, got %#v err=%v", listBody, err)
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log %q: %v", auditPath, err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditBytes)), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 execute_tmux audit records, got %d:\n%s", len(lines), string(auditBytes))
	}
}
