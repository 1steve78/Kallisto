package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcphub "github.com/1steve78/mcp-hub/internal/mcp"
	"github.com/1steve78/mcp-hub/internal/tools"
)

func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_MCP_SERVE_SUBPROCESS") == "1" {
		if err := Run(os.Args[1:]); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func TestMCPServeStdioClientExitCriteria(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error = %v", err)
	}

	dir := t.TempDir()
	t.Chdir(dir)

	var workerRequests []tools.SandboxExecuteRequest
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/execute" {
			http.NotFound(w, r)
			return
		}
		var req tools.SandboxExecuteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		workerRequests = append(workerRequests, req)
		exit0 := 0
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tools.SandboxCommandResult{
			CommandID: "cmd-77",
			Status:    "completed",
			Stdout:    "sandbox_exec:" + req.Command + ":eng=" + req.Engagement,
			ExitCode:  &exit0,
		})
	}))
	defer worker.Close()

	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := `ollama:
  base_url: "http://localhost:11434"
  default_model: "qwen3:1.7b"
  timeout_seconds: 30
sandbox:
  worker_url: "` + worker.URL + `"
  engagement_id: "default"
  timeout_seconds: 5
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-populate a file in the engagement directory so read_file stays local in Go.
	engDir := filepath.Join(dir, "engagements", "engagement-alpha")
	if err := os.MkdirAll(engDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(engDir, "scope.txt"), []byte("10.10.0.0/24"), 0o644); err != nil {
		t.Fatal(err)
	}

	var promptOut bytes.Buffer
	prompter := NewTerminalPrompter(strings.NewReader("a\nd\n"), &promptOut)

	client := mcphub.NewClient(mcphub.ServerConfig{
		Name:      "mcp-hub-self",
		Transport: "stdio",
		Command:   exe,
		Args:      []string{"--config", cfgPath, "mcp", "serve", "--engagement", "alpha"},
		Env: map[string]string{
			"GO_WANT_MCP_SERVE_SUBPROCESS": "1",
		},
		Enabled:  true,
		Prompter: prompter,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}
	defer func() { _ = client.Close() }()

	discovered, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("client.ListTools() error = %v", err)
	}
	foundRun := false
	foundRead := false
	for _, tl := range discovered {
		if tl.Name == "run_command" {
			foundRun = true
		}
		if tl.Name == "read_file" {
			foundRead = true
		}
	}
	if !foundRun || !foundRead {
		t.Fatalf("expected run_command and read_file in discovered tools: %#v", discovered)
	}

	// 1. Local read-only tool executes in engagement-alpha without prompting or hitting sandbox worker.
	readRes, err := client.CallTool(ctx, "read_file", map[string]any{"path": "scope.txt"})
	if err != nil || readRes.IsError || !strings.Contains(strings.Join(readRes.Content, ""), "10.10.0.0/24") {
		t.Fatalf("read_file over mcp serve failed: res=%#v err=%v", readRes, err)
	}

	// 2. Approved run_command executes via sandbox worker scoped to engagement alpha.
	runRes, err := client.CallTool(ctx, "run_command", map[string]any{
		"command": "echo mcp_serve_ok",
		"cwd":     "sub",
	})
	if err != nil || runRes.IsError {
		t.Fatalf("approved run_command over mcp serve failed: res=%#v err=%v", runRes, err)
	}
	joined := strings.Join(runRes.Content, "\n")
	if !strings.Contains(joined, "sandbox_exec:echo mcp_serve_ok:eng=alpha") {
		t.Fatalf("unexpected run_command output: %s", joined)
	}

	// 3. Denied run_command does not hit worker.
	denyRes, err := client.CallTool(ctx, "run_command", map[string]any{"command": "id"})
	if err == nil || !denyRes.IsError || !strings.Contains(strings.Join(denyRes.Content, ""), "denied") {
		t.Fatalf("denied run_command expected execution error, got res=%#v err=%v", denyRes, err)
	}

	// 4. Escaping cwd is blocked by policy before prompting or hitting worker.
	escapeRes, err := client.CallTool(ctx, "run_command", map[string]any{"command": "ls", "cwd": "../../etc"})
	if err == nil || !escapeRes.IsError {
		t.Fatalf("escaping cwd expected error, got res=%#v err=%v", escapeRes, err)
	}

	if len(workerRequests) != 1 {
		t.Fatalf("expected exactly 1 HTTP worker request, got %d: %#v", len(workerRequests), workerRequests)
	}
	if workerRequests[0].Engagement != "alpha" || workerRequests[0].Cwd != "sub" {
		t.Fatalf("worker request = %#v, want engagement=alpha cwd=sub", workerRequests[0])
	}

	renderedPrompt := promptOut.String()
	for _, want := range []string{
		"TOOL APPROVAL",
		"Tool:      run_command",
		"Action:    Execute Command (Risk: HIGH)",
		"->Allowed once",
		"->Denied",
	} {
		if !strings.Contains(renderedPrompt, want) {
			t.Errorf("approval output missing %q:\n%s", want, renderedPrompt)
		}
	}

	if err := client.Close(); err != nil {
		t.Fatalf("client.Close() error = %v", err)
	}

	auditRaw, err := os.ReadFile(filepath.Join(dir, "audits", "engagement-alpha.jsonl"))
	if err != nil {
		t.Fatalf("expected audit log at audits/engagement-alpha.jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 audit records, got %d:\n%s", len(lines), string(auditRaw))
	}

	wantAudit := []struct {
		tool     string
		decision string
		approval string
	}{
		{"read_file", "allowed", "auto_allowed"},
		{"run_command", "allowed", "user_approved"},
		{"run_command", "denied", "user_denied"},
		{"run_command", "denied", "policy_blocked"},
	}
	for i, want := range wantAudit {
		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
			t.Fatalf("audit line %d invalid JSON: %v", i, err)
		}
		if rec["tool"] != want.tool || rec["decision"] != want.decision || rec["approval"] != want.approval {
			t.Errorf("audit line %d = %#v, want %+v", i, rec, want)
		}
	}
}

func TestMCPServeFullAccessAsksOnceAndAuditsSessionGrant(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error = %v", err)
	}

	dir := t.TempDir()
	t.Chdir(dir)

	var commands []string
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/execute" {
			http.NotFound(w, r)
			return
		}
		var req tools.SandboxExecuteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		commands = append(commands, req.Command)
		exit0 := 0
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tools.SandboxCommandResult{
			CommandID: "cmd-fa",
			Status:    "completed",
			Stdout:    "fa:" + req.Command,
			ExitCode:  &exit0,
		})
	}))
	defer worker.Close()

	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := `ollama:
  base_url: "http://localhost:11434"
  default_model: "qwen3:1.7b"
  timeout_seconds: 30
sandbox:
  worker_url: "` + worker.URL + `"
  engagement_id: "default"
  timeout_seconds: 5
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Only one approval ("a\n") is supplied for two run_command invocations.
	var promptOut bytes.Buffer
	prompter := NewTerminalPrompter(strings.NewReader("a\n"), &promptOut)

	client := mcphub.NewClient(mcphub.ServerConfig{
		Name:      "mcp-hub-self",
		Transport: "stdio",
		Command:   exe,
		Args:      []string{"--config", cfgPath, "mcp", "serve", "--engagement", "fa", "--full-access"},
		Env: map[string]string{
			"GO_WANT_MCP_SERVE_SUBPROCESS": "1",
		},
		Enabled:  true,
		Prompter: prompter,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("client.Connect() error = %v", err)
	}
	defer func() { _ = client.Close() }()

	res1, err := client.CallTool(ctx, "run_command", map[string]any{"command": "id"})
	if err != nil || res1.IsError {
		t.Fatalf("call 1 failed: res=%#v err=%v", res1, err)
	}
	res2, err := client.CallTool(ctx, "run_command", map[string]any{"command": "ip route"})
	if err != nil || res2.IsError {
		t.Fatalf("call 2 failed: res=%#v err=%v", res2, err)
	}
	if _, err := client.CallTool(ctx, "run_command", map[string]any{"command": "ls", "cwd": "../../etc"}); err == nil {
		t.Fatalf("escaping cwd should still be blocked in full access mode")
	}

	if len(commands) != 2 {
		t.Fatalf("worker commands = %#v, want 2", commands)
	}
	if strings.Count(promptOut.String(), "TOOL APPROVAL") != 1 {
		t.Fatalf("expected exactly 1 approval box in full-access mode, got:\n%s", promptOut.String())
	}

	if err := client.Close(); err != nil {
		t.Fatalf("client.Close() error = %v", err)
	}

	auditRaw, err := os.ReadFile(filepath.Join(dir, "audits", "engagement-fa.jsonl"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(auditRaw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit records, got %d:\n%s", len(lines), string(auditRaw))
	}
	wantApprovals := []string{"session_granted", "full_access_auto", "policy_blocked"}
	for i, want := range wantApprovals {
		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
			t.Fatalf("audit line %d invalid JSON: %v", i, err)
		}
		if rec["approval"] != want {
			t.Errorf("audit line %d approval = %v, want %q", i, rec["approval"], want)
		}
	}
}
