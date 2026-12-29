package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1steve78/mcp-hub/internal/agent"
	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

type stubProvider struct {
	turns []ollama.Message
	idx   int
}

func (p *stubProvider) Chat(_ context.Context, _ []ollama.Message, _ []tools.ToolDefinition) (ollama.Message, error) {
	msg := p.turns[p.idx]
	p.idx++
	return msg, nil
}

type fakePrompter struct {
	decisions []security.ApprovalDecision
	idx       int
}

func (p *fakePrompter) PromptApproval(_ context.Context, _ security.ApprovalRequest) (security.ApprovalDecision, error) {
	d := p.decisions[p.idx]
	p.idx++
	return d, nil
}

type echoExecTool struct {
	name   string
	output string
}

func (t *echoExecTool) Name() string        { return t.name }
func (t *echoExecTool) Description() string { return "test sandbox tool" }
func (t *echoExecTool) Schema() tools.ParametersSchema {
	return tools.NewObjectSchema(map[string]tools.Property{
		"command": {Type: "string"},
		"cwd":     {Type: "string"},
	}, "command")
}
func (t *echoExecTool) Execute(_ context.Context, _ json.RawMessage) tools.Result {
	return tools.Result{Content: t.output}
}

func TestRecordStubReplayLiveReplayAndDiff(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(wsDir, "note.txt"), []byte("v1-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws, err := security.NewWorkspace(wsDir)
	if err != nil {
		t.Fatal(err)
	}

	execTool := &echoExecTool{name: "run_command", output: "sandbox-out-v1"}
	reg := tools.NewRegistry()
	if err := reg.Register(tools.NewReadFileTool(ws)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(execTool); err != nil {
		t.Fatal(err)
	}

	traceDir := filepath.Join(t.TempDir(), "replays", "engagement-alpha")
	recorder := NewRecorder(RecorderOptions{
		Engagement: "alpha",
		Source:     "chat",
		Model:      "test-model",
		Workspace:  wsDir,
		Dir:        traceDir,
	})

	provider := &stubProvider{
		turns: []ollama.Message{
			{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{
					{ID: "c1", Function: ollama.FunctionCall{Name: "read_file", Arguments: json.RawMessage(`{"path":"note.txt"}`)}},
					{ID: "c2", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"id"}`)}},
					{ID: "c3", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"rm -rf /tmp/x"}`)}},
					{ID: "c4", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"ls","cwd":"../../etc"}`)}},
				},
			},
			{
				Role:    ollama.RoleAssistant,
				Content: "Done analyzing workspace.",
			},
		},
	}

	var auditBuf bytes.Buffer
	ag := agent.New(provider, reg, "system", agent.Hooks{}, agent.SecurityConfig{
		Policy:     security.DefaultPolicy(ws),
		Approvals:  security.NewApprovalManager(&fakePrompter{decisions: []security.ApprovalDecision{security.ApprovalAllow, security.ApprovalDeny}}),
		Audit:      logging.NewAuditLogger(&auditBuf),
		Engagement: "alpha",
		Model:      "test-model",
		Recorder:   recorder,
	})

	reply, err := ag.Run(context.Background(), "Inspect note.txt and run checks")
	if err != nil {
		t.Fatalf("Agent.Run() error = %v", err)
	}
	if reply != "Done analyzing workspace." {
		t.Fatalf("reply = %q", reply)
	}

	tracePath := recorder.OutputPath()
	loaded, err := LoadTrace(tracePath)
	if err != nil {
		t.Fatalf("LoadTrace() error = %v", err)
	}
	if loaded.Engagement != "alpha" || len(loaded.Events) != 6 {
		t.Fatalf("unexpected trace metadata/events: eng=%q count=%d", loaded.Engagement, len(loaded.Events))
	}

	list, err := ListTraces(traceDir)
	if err != nil || len(list) != 1 || list[0].RunID != loaded.RunID {
		t.Fatalf("ListTraces() = %#v, err=%v", list, err)
	}

	// 1. Offline deterministic stub replay reproduces 0 diffs even without original workspace.
	var stubAuditBuf bytes.Buffer
	stubReport, err := Replay(context.Background(), loaded, ReplayOptions{
		Mode:  ModeStub,
		Audit: logging.NewAuditLogger(&stubAuditBuf),
	})
	if err != nil {
		t.Fatalf("Replay(stub) error = %v", err)
	}
	if !stubReport.Passed || !stubReport.Diff.Identical {
		t.Fatalf("expected identical stub replay, got diff:\n%s", FormatDiff(stubReport.Diff))
	}

	// 2. Live replay detects environmental drift cleanly when underlying file/command output changes.
	if err := os.WriteFile(filepath.Join(wsDir, "note.txt"), []byte("v2-mutated"), 0o644); err != nil {
		t.Fatal(err)
	}
	execTool.output = "sandbox-out-v2"

	liveReport, err := Replay(context.Background(), loaded, ReplayOptions{
		Mode:      ModeLive,
		Registry:  reg,
		Workspace: ws,
	})
	if err != nil {
		t.Fatalf("Replay(live) error = %v", err)
	}
	if liveReport.Passed {
		t.Fatalf("expected live replay to surface drift after file and output mutation")
	}
	diffText := FormatDiff(liveReport.Diff)
	if !strings.Contains(diffText, "v1-content") || !strings.Contains(diffText, "v2-mutated") || !strings.Contains(diffText, "sandbox-out-v2") {
		t.Fatalf("unexpected diff output:\n%s", diffText)
	}
}

func TestFullAccessSessionReplaysDeterministically(t *testing.T) {
	wsDir := t.TempDir()
	ws, err := security.NewWorkspace(wsDir)
	if err != nil {
		t.Fatal(err)
	}

	reg := tools.NewRegistry()
	if err := reg.Register(&echoExecTool{name: "run_command", output: "ok"}); err != nil {
		t.Fatal(err)
	}

	traceDir := filepath.Join(t.TempDir(), "replays", "engagement-fa")
	recorder := NewRecorder(RecorderOptions{
		Engagement: "fa",
		Source:     "chat",
		Model:      "test-model",
		Workspace:  wsDir,
		Dir:        traceDir,
	})

	provider := &stubProvider{
		turns: []ollama.Message{
			{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{
					{ID: "c1", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"id"}`)}},
					{ID: "c2", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"ip addr"}`)}},
				},
			},
			{Role: ollama.RoleAssistant, Content: "Done."},
		},
	}

	ag := agent.New(provider, reg, "system", agent.Hooks{}, agent.SecurityConfig{
		Policy:     security.DefaultPolicy(ws),
		Approvals:  security.NewApprovalManagerWithMode(&fakePrompter{decisions: []security.ApprovalDecision{security.ApprovalAllow}}, security.ApprovalModeFullAccess),
		Engagement: "fa",
		Model:      "test-model",
		Recorder:   recorder,
	})

	if _, err := ag.Run(context.Background(), "Run checks"); err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	loaded, err := LoadTrace(recorder.OutputPath())
	if err != nil {
		t.Fatalf("LoadTrace() error = %v", err)
	}
	report, err := Replay(context.Background(), loaded, ReplayOptions{Mode: ModeStub})
	if err != nil {
		t.Fatalf("Replay(stub) error = %v", err)
	}
	if !report.Passed || !report.Diff.Identical {
		t.Fatalf("expected identical full-access stub replay, got diff:\n%s", FormatDiff(report.Diff))
	}
}
