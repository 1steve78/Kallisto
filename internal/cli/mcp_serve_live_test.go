package cli

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	internalmcp "github.com/1steve78/mcp-hub/internal/mcp"
	"github.com/1steve78/mcp-hub/internal/security"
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
	for _, required := range []string{"read_file", "list_files", "run_command", "command_output", "command_status", "kill_command"} {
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
