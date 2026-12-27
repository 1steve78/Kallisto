package mcp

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

	"github.com/1steve78/mcp-hub/internal/agent"
	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type stubPrompter struct {
	decisions []security.ApprovalDecision
	requests  []security.ApprovalRequest
	idx       int
}

func (p *stubPrompter) PromptApproval(_ context.Context, req security.ApprovalRequest) (security.ApprovalDecision, error) {
	p.requests = append(p.requests, req)
	i := p.idx
	p.idx++
	if i < len(p.decisions) {
		return p.decisions[i], nil
	}
	return security.ApprovalDeny, nil
}

func TestServerExposesRegistryAndRoutesThroughPolicyApprovalAndAudit(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hello engagement"), 0o644); err != nil {
		t.Fatal(err)
	}

	var workerCalls int
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		workerCalls++
		var req tools.SandboxExecuteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		exit0 := 0
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tools.SandboxCommandResult{
			CommandID: "cmd-1",
			Status:    "completed",
			Stdout:    "ran:" + req.Command + " eng:" + req.Engagement,
			ExitCode:  &exit0,
		})
	}))
	defer worker.Close()

	ws, err := security.NewWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}

	registry := tools.NewRegistry()
	if err := registry.Register(tools.NewReadFileTool(ws)); err != nil {
		t.Fatal(err)
	}
	sbClient, err := tools.NewSandboxClient(worker.URL)
	if err != nil {
		t.Fatal(err)
	}
	sandboxTools := tools.NewSandboxTools(sbClient.WithEngagement("eng-a"))
	for _, tl := range sandboxTools {
		if err := registry.Register(tl); err != nil {
			t.Fatal(err)
		}
	}

	var auditBuf bytes.Buffer
	audit := logging.NewAuditLogger(&auditBuf)
	approvals := security.NewApprovalManager(NewMCPApprovalPrompter(nil))
	runner := agent.NewToolRunner(registry, agent.SecurityConfig{
		Policy:    security.DefaultPolicy(ws),
		Approvals: approvals,
		Audit:     audit,
	})

	server, err := NewServer("mcp-hub-test", "0.1.0", registry, runner)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}

	serverTransport, clientTransport := sdkmcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serverErrCh := make(chan error, 1)
	go func() {
		serverErrCh <- server.Run(ctx, serverTransport)
	}()

	clientPrompter := &stubPrompter{
		decisions: []security.ApprovalDecision{security.ApprovalAllow, security.ApprovalDeny},
	}
	client := NewClient(ServerConfig{
		Name:     "self",
		Enabled:  true,
		Prompter: clientPrompter,
	})
	session, err := client.client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client Connect() error = %v", err)
	}
	defer func() { _ = session.Close() }()

	toolsRes, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	wantToolCount := 1 + len(sandboxTools)
	if len(toolsRes.Tools) != wantToolCount {
		t.Fatalf("ListTools() count = %d, want %d", len(toolsRes.Tools), wantToolCount)
	}

	// 1. Read-only tool executes locally without prompting.
	readRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"path": "notes.txt"},
	})
	if err != nil || readRes.IsError {
		t.Fatalf("read_file failed: res=%#v err=%v", readRes, err)
	}
	if text := readRes.Content[0].(*sdkmcp.TextContent).Text; text != "hello engagement" {
		t.Errorf("read_file text = %q", text)
	}
	if len(clientPrompter.requests) != 0 {
		t.Fatalf("read_file unexpectedly prompted for approval")
	}

	// 2. Approved run_command executes via HTTP worker scoped to eng-a.
	runRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "run_command",
		Arguments: map[string]any{"command": "echo hi"},
	})
	if err != nil || runRes.IsError {
		t.Fatalf("approved run_command failed: res=%#v err=%v", runRes, err)
	}
	if text := runRes.Content[0].(*sdkmcp.TextContent).Text; !strings.Contains(text, "ran:echo hi eng:eng-a") {
		t.Errorf("unexpected run_command output: %q", text)
	}
	if workerCalls != 1 {
		t.Errorf("workerCalls = %d, want 1", workerCalls)
	}

	// 3. Denied run_command does not hit worker.
	denyRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "run_command",
		Arguments: map[string]any{"command": "rm -rf /"},
	})
	if err != nil || !denyRes.IsError {
		t.Fatalf("denied run_command expected IsError=true, got res=%#v err=%v", denyRes, err)
	}
	if workerCalls != 1 {
		t.Errorf("workerCalls after deny = %d, want 1", workerCalls)
	}

	// 4. Policy-blocked escaping cwd does not prompt or hit worker.
	escapeRes, err := session.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "run_command",
		Arguments: map[string]any{"command": "ls", "cwd": "../../etc"},
	})
	if err != nil || !escapeRes.IsError {
		t.Fatalf("escaping cwd expected IsError=true, got res=%#v err=%v", escapeRes, err)
	}
	if len(clientPrompter.requests) != 2 || workerCalls != 1 {
		t.Errorf("escaping cwd prompted or hit worker: prompts=%d calls=%d", len(clientPrompter.requests), workerCalls)
	}

	auditLines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(auditLines) != 4 {
		t.Fatalf("expected 4 audit records, got %d:\n%s", len(auditLines), auditBuf.String())
	}
}
