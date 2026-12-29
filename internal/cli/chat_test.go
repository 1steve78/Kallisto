package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1steve78/mcp-hub/internal/agent"
	"github.com/1steve78/mcp-hub/internal/config"
	mcphub "github.com/1steve78/mcp-hub/internal/mcp"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/tools"
)

func TestResolveDefaultModel(t *testing.T) {
	models := []ollama.Model{
		{Name: "llama3.2:latest"},
		{Name: "qwen3:1.7b"},
	}

	tests := []struct {
		name       string
		configured string
		models     []ollama.Model
		want       string
		wantErr    string
	}{
		{
			name:       "configured model is installed",
			configured: "qwen3:1.7b",
			models:     models,
			want:       "qwen3:1.7b",
		},
		{
			name:       "configured model is unavailable",
			configured: "missing-model",
			models:     models,
			wantErr:    `configured Ollama model "missing-model" is not installed`,
		},
		{
			name:       "no models are installed",
			configured: "qwen3:1.7b",
			wantErr:    "no Ollama models are installed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveDefaultModel(tc.configured, tc.models)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveDefaultModel returned error: %v", err)
			}
			if got != tc.want {
				t.Errorf("expected model %q, got %q", tc.want, got)
			}
		})
	}
}

func TestAgentClearResetsHistory(t *testing.T) {
	t.Chdir(t.TempDir())

	client := ollama.NewClient(config.OllamaConfig{
		BaseURL:        "http://localhost:11434",
		DefaultModel:   "test-model",
		TimeoutSeconds: 1,
	})
	executor, _, cleanup, err := newAgent(client, config.OllamaConfig{}, nil, config.LoggingConfig{}, config.SandboxConfig{})
	if err != nil {
		t.Fatalf("newAgent returned error: %v", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("cleanup returned error: %v", err)
		}
	}()

	history := executor.History()
	if len(history) != 1 {
		t.Fatalf("expected 1 system message, got %d", len(history))
	}
	if history[0].Role != ollama.RoleSystem {
		t.Errorf("expected system role, got %q", history[0].Role)
	}

	executor.Clear()
	history = executor.History()
	if len(history) != 1 {
		t.Fatalf("expected clear to restore 1 system message, got %d", len(history))
	}
}

func TestNewToolRegistryRegistersTools(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "readme.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	registry, err := newToolRegistry(root)
	if err != nil {
		t.Fatalf("newToolRegistry returned error: %v", err)
	}

	definitions := registry.Definitions()
	if len(definitions) != 6 {
		t.Fatalf("expected 6 registered tools, got %d", len(definitions))
	}

	var readFileSchema, searchFilesSchema tools.ParametersSchema
	registeredNames := make(map[string]bool, len(definitions))
	for _, definition := range definitions {
		registeredNames[definition.Function.Name] = true
		if definition.Function.Name == "read_file" {
			readFileSchema = definition.Function.Parameters
		}
		if definition.Function.Name == "search_files" {
			searchFilesSchema = definition.Function.Parameters
		}
	}
	for _, name := range []string{"get_time", "list_files", "read_file", "search_files", "git_status", "git_diff"} {
		if !registeredNames[name] {
			t.Errorf("expected %q to be registered", name)
		}
	}
	if len(readFileSchema.Required) != 1 || readFileSchema.Required[0] != "path" {
		t.Fatalf("expected read_file schema to require path, got %#v", readFileSchema.Required)
	}
	if len(searchFilesSchema.Required) != 1 || searchFilesSchema.Required[0] != "query" {
		t.Fatalf("expected search_files schema to require query, got %#v", searchFilesSchema.Required)
	}

	readFile, err := registry.Get("read_file")
	if err != nil {
		t.Fatalf("read_file was not registered: %v", err)
	}
	result := readFile.Execute(context.Background(), json.RawMessage(`{"path":"docs/readme.txt"}`))
	if result.IsError || result.Content != "hello" {
		t.Fatalf("unexpected read_file result: %#v", result)
	}

	listFiles, err := registry.Get("list_files")
	if err != nil {
		t.Fatalf("list_files was not registered: %v", err)
	}
	result = listFiles.Execute(context.Background(), json.RawMessage(`{"path":"docs"}`))
	if result.IsError || result.Content != "readme.txt" {
		t.Fatalf("unexpected list_files result: %#v", result)
	}

	searchFiles, err := registry.Get("search_files")
	if err != nil {
		t.Fatalf("search_files was not registered: %v", err)
	}
	result = searchFiles.Execute(context.Background(), json.RawMessage(`{"query":"hello","path":"docs"}`))
	if result.IsError || result.Content != "docs/readme.txt:1\nhello" {
		t.Fatalf("unexpected search_files result: %#v", result)
	}
}

type replFakeProvider struct {
	reply string
}

func (p *replFakeProvider) Chat(_ context.Context, _ []ollama.Message, _ []tools.ToolDefinition) (ollama.Message, error) {
	return ollama.Message{Role: ollama.RoleAssistant, Content: p.reply}, nil
}

func TestRunChatREPLWithIOHandlesSlashCommandsAndPrompts(t *testing.T) {
	registry := tools.NewRegistry()
	if err := registry.Register(tools.NewTimeTool()); err != nil {
		t.Fatal(err)
	}

	manager := mcphub.NewManager()
	_ = manager.ConnectAll(context.Background(), []mcphub.ServerConfig{
		{Name: "github", Transport: "stdio", Command: "npx", Enabled: false},
	})

	executor := agent.New(&replFakeProvider{reply: "Hello from mock model"}, registry, "system", agent.Hooks{})

	input := strings.NewReader("/help\n/servers\n/tools\nhi there\n/clear\n/exit\n")
	var output bytes.Buffer

	_, err := runChatREPLWithIO(context.Background(), input, &output, executor, manager, 5*time.Second)
	if err != nil {
		t.Fatalf("runChatREPLWithIO() error = %v", err)
	}

	text := output.String()
	for _, want := range []string{
		"REPL Commands: /help, /servers, /tools, /full-access [on|off], /clear, /exit, /quit",
		"MCP Servers (1):",
		"- github [Disabled]",
		"Registered Tools (1):",
		"- get_time:",
		"Kallisto > Hello from mock model",
		"Conversation cleared.",
		"Session ended.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("REPL output missing %q:\n%s", want, text)
		}
	}
}

func TestNewAgentDegradesGracefullyAndWritesAuditToFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	turn := 0
	mockOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		turn++
		w.Header().Set("Content-Type", "application/json")
		var msg ollama.Message
		if turn == 1 {
			msg = ollama.Message{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{{
					ID: "call-time-1",
					Function: ollama.FunctionCall{
						Name:      "get_time",
						Arguments: json.RawMessage(`{}`),
					},
				}},
			}
		} else {
			msg = ollama.Message{
				Role:    ollama.RoleAssistant,
				Content: "Checked the current time.",
			}
		}
		_ = json.NewEncoder(w).Encode(ollama.ChatResponse{
			Model:   "test-model",
			Message: msg,
			Done:    true,
		})
	}))
	defer mockOllama.Close()

	client := ollama.NewClient(config.OllamaConfig{
		BaseURL:        mockOllama.URL,
		DefaultModel:   "test-model",
		TimeoutSeconds: 5,
	})
	servers := []config.MCPServerConfig{
		{
			Name:      "broken",
			Transport: "stdio",
			Command:   "mcp-hub-missing-binary",
			Enabled:   true,
		},
		{
			Name:      "github",
			Transport: "stdio",
			Command:   "npx",
			Enabled:   false,
		},
	}

	executor, manager, cleanup, err := newAgent(client, config.OllamaConfig{}, servers, config.LoggingConfig{}, config.SandboxConfig{})
	if err != nil {
		t.Fatalf("newAgent() should degrade gracefully on failed MCP server, got error: %v", err)
	}
	cleaned := false
	defer func() {
		if !cleaned && cleanup != nil {
			_ = cleanup()
		}
	}()

	statuses := manager.ServerStatuses()
	if len(statuses) != 2 {
		t.Fatalf("ServerStatuses() count = %d, want 2", len(statuses))
	}
	if statuses[0].Name != "broken" || statuses[0].State != mcphub.StateFailed {
		t.Errorf("statuses[0] = %#v, want broken [Failed]", statuses[0])
	}
	if statuses[1].Name != "github" || statuses[1].State != mcphub.StateDisabled {
		t.Errorf("statuses[1] = %#v, want github [Disabled]", statuses[1])
	}

	hasGetTime := false
	for _, def := range executor.ToolDefinitions() {
		if def.Function.Name == "get_time" {
			hasGetTime = true
			break
		}
	}
	if !hasGetTime {
		t.Fatal("built-in get_time tool missing after degraded MCP startup")
	}

	// Capture stdout while running REPL and executing get_time to verify audit JSON
	// is written to the dedicated file and does not interleave with stdout output.
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w

	var replOut bytes.Buffer
	_, replErr := runChatREPLWithIO(
		context.Background(),
		strings.NewReader("/servers\nwhat time is it\n/exit\n"),
		&replOut,
		executor,
		manager,
		5*time.Second,
	)

	_ = w.Close()
	os.Stdout = oldStdout
	var capturedStdout bytes.Buffer
	_, _ = capturedStdout.ReadFrom(r)
	_ = r.Close()

	if replErr != nil {
		t.Fatalf("runChatREPLWithIO() error = %v", replErr)
	}
	text := replOut.String()
	for _, want := range []string{
		"Warning: 1 MCP server(s) failed to connect",
		"- broken [Failed]",
		"- github [Disabled]",
		"Kallisto > Checked the current time.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("REPL output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(capturedStdout.String(), `"tool_execution"`) {
		t.Fatalf("stdout leaked audit JSON:\n%s", capturedStdout.String())
	}

	if err := cleanup(); err != nil {
		t.Fatalf("cleanup() error = %v", err)
	}
	cleaned = true

	expectedAuditPath := filepath.Join(dir, "audits", "engagement-default.jsonl")
	rawAudit, readErr := os.ReadFile(expectedAuditPath)
	if readErr != nil {
		t.Fatalf("expected audit log file at %s: %v", expectedAuditPath, readErr)
	}
	var auditRecord map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(rawAudit), &auditRecord); err != nil {
		t.Fatalf("invalid audit JSON %q: %v", string(rawAudit), err)
	}
	if auditRecord["event"] != "tool_execution" || auditRecord["tool"] != "get_time" {
		t.Fatalf("unexpected audit record: %#v", auditRecord)
	}
}

func TestChatSessionRunCommandApprovalSandboxExecutionAndAuditTrail(t *testing.T) {
	runCase := func(t *testing.T, argsJSON, approvalInput, wantReply string, wantWorkerCalls int, wantDecision, wantApproval, wantExec string) {
		t.Helper()

		dir := t.TempDir()
		t.Chdir(dir)

		var workerCalls int
		worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			workerCalls++
			if r.Method != http.MethodPost || r.URL.Path != "/execute" {
				http.NotFound(w, r)
				return
			}
			var req tools.SandboxExecuteRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			exit0 := 0
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(tools.SandboxCommandResult{
				CommandID:  "cmd-101",
				Status:     "completed",
				Stdout:     "from_sandbox\n",
				ExitCode:   &exit0,
				DurationMS: 4,
			})
		}))
		defer worker.Close()

		turn := 0
		var secondTurnToolOutput string
		mockOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/chat" {
				http.NotFound(w, r)
				return
			}
			var req ollama.ChatRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			turn++
			w.Header().Set("Content-Type", "application/json")
			var msg ollama.Message
			if turn == 1 {
				msg = ollama.Message{
					Role: ollama.RoleAssistant,
					ToolCalls: []ollama.ToolCall{{
						ID: "call-run-1",
						Function: ollama.FunctionCall{
							Name:      "run_command",
							Arguments: json.RawMessage(argsJSON),
						},
					}},
				}
			} else {
				if len(req.Messages) > 0 {
					secondTurnToolOutput = req.Messages[len(req.Messages)-1].Content
				}
				msg = ollama.Message{
					Role:    ollama.RoleAssistant,
					Content: wantReply,
				}
			}
			_ = json.NewEncoder(w).Encode(ollama.ChatResponse{
				Model:   "test-model",
				Message: msg,
				Done:    true,
			})
		}))
		defer mockOllama.Close()

		client := ollama.NewClient(config.OllamaConfig{
			BaseURL:        mockOllama.URL,
			DefaultModel:   "test-model",
			TimeoutSeconds: 5,
		})

		var sessionOut bytes.Buffer
		executor, _, cleanup, err := newAgentWithIO(
			client,
			config.OllamaConfig{},
			nil,
			config.LoggingConfig{},
			config.SandboxConfig{WorkerURL: worker.URL, EngagementID: "default", TimeoutSeconds: 5},
			strings.NewReader(approvalInput),
			&sessionOut,
		)
		if err != nil {
			t.Fatalf("newAgentWithIO() error = %v", err)
		}

		reply, err := executor.Run(context.Background(), "Run echo in sandbox")
		if closeErr := cleanup(); closeErr != nil {
			t.Fatalf("cleanup() error = %v", closeErr)
		}
		if err != nil {
			t.Fatalf("executor.Run() error = %v", err)
		}
		if reply != wantReply {
			t.Fatalf("reply = %q, want %q", reply, wantReply)
		}
		if workerCalls != wantWorkerCalls {
			t.Fatalf("worker HTTP calls = %d, want %d", workerCalls, wantWorkerCalls)
		}
		if wantWorkerCalls > 0 && !strings.Contains(secondTurnToolOutput, "from_sandbox") {
			t.Fatalf("agent loop did not receive sandbox output: %q", secondTurnToolOutput)
		}

		if wantApproval == "user_approved" {
			rendered := sessionOut.String()
			for _, want := range []string{
				"TOOL APPROVAL",
				"Tool:      run_command",
				"Action:    Execute Command (Risk: HIGH)",
				"Resource:  echo from_sandbox",
				"->Allowed once",
			} {
				if !strings.Contains(rendered, want) {
					t.Errorf("approval prompt missing %q:\n%s", want, rendered)
				}
			}
		}

		rawAudit, err := os.ReadFile(filepath.Join(dir, "audits", "engagement-default.jsonl"))
		if err != nil {
			t.Fatalf("failed to read audit log: %v", err)
		}
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(rawAudit), &rec); err != nil {
			t.Fatalf("invalid audit JSON %q: %v", string(rawAudit), err)
		}
		if rec["tool"] != "run_command" || rec["decision"] != wantDecision || rec["approval"] != wantApproval || rec["execution"] != wantExec {
			t.Fatalf("unexpected audit record: %#v", rec)
		}
	}

	t.Run("approved executes in sandbox worker with full audit trail", func(t *testing.T) {
		runCase(
			t,
			`{"command":"echo from_sandbox","cwd":"sub","timeout":5}`,
			"a\n",
			"Sandbox printed from_sandbox.",
			1,
			"allowed",
			"user_approved",
			"success",
		)
	})

	t.Run("denied blocks sandbox worker call and records audit", func(t *testing.T) {
		runCase(
			t,
			`{"command":"echo from_sandbox"}`,
			"d\n",
			"Denied by user.",
			0,
			"denied",
			"user_denied",
			"skipped",
		)
	})

	t.Run("escaping cwd blocked by policy before approval prompt or worker call", func(t *testing.T) {
		runCase(
			t,
			`{"command":"ls","cwd":"../../etc"}`,
			"",
			"Blocked by policy.",
			0,
			"denied",
			"policy_blocked",
			"skipped",
		)
	})
}

func TestLiveDockerSandboxStage4EndToEnd(t *testing.T) {
	if os.Getenv("MCP_HUB_LIVE_DOCKER") != "1" {
		t.Skip("set MCP_HUB_LIVE_DOCKER=1 to run against live Docker sandbox worker")
	}

	workerURL := os.Getenv("MCP_HUB_SANDBOX_URL")
	if strings.TrimSpace(workerURL) == "" {
		workerURL = "http://127.0.0.1:8080"
	}

	dir := t.TempDir()
	t.Chdir(dir)

	turn := 0
	var capturedCommandID string
	var toolOutputs []string
	mockOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		var req ollama.ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if len(req.Messages) > 0 && req.Messages[len(req.Messages)-1].Role == ollama.RoleTool {
			lastContent := req.Messages[len(req.Messages)-1].Content
			toolOutputs = append(toolOutputs, lastContent)
			var parsed tools.SandboxCommandResult
			if json.Unmarshal([]byte(lastContent), &parsed) == nil && parsed.CommandID != "" {
				capturedCommandID = parsed.CommandID
			}
		}

		turn++
		w.Header().Set("Content-Type", "application/json")
		var msg ollama.Message
		switch turn {
		case 1:
			msg = ollama.Message{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{{
					ID: "live-fg-1",
					Function: ollama.FunctionCall{
						Name:      "run_command",
						Arguments: json.RawMessage(`{"command":"uname -s && pwd && echo live_docker_ok","timeout":10}`),
					},
				}},
			}
		case 2:
			msg = ollama.Message{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{{
					ID: "live-bg-2",
					Function: ollama.FunctionCall{
						Name:      "run_command",
						Arguments: json.RawMessage(`{"command":"echo live_bg_stream; sleep 10","timeout":15,"background":true}`),
					},
				}},
			}
		case 3:
			time.Sleep(150 * time.Millisecond)
			msg = ollama.Message{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{{
					ID: "live-out-3",
					Function: ollama.FunctionCall{
						Name:      "command_output",
						Arguments: json.RawMessage(fmt.Sprintf(`{"command_id":%q,"stream":"stdout"}`, capturedCommandID)),
					},
				}},
			}
		case 4:
			msg = ollama.Message{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{{
					ID: "live-kill-4",
					Function: ollama.FunctionCall{
						Name:      "kill_command",
						Arguments: json.RawMessage(fmt.Sprintf(`{"command_id":%q}`, capturedCommandID)),
					},
				}},
			}
		default:
			msg = ollama.Message{
				Role:    ollama.RoleAssistant,
				Content: "Live Docker sandbox lifecycle complete.",
			}
		}

		_ = json.NewEncoder(w).Encode(ollama.ChatResponse{
			Model:   "test-model",
			Message: msg,
			Done:    true,
		})
	}))
	defer mockOllama.Close()

	client := ollama.NewClient(config.OllamaConfig{
		BaseURL:        mockOllama.URL,
		DefaultModel:   "test-model",
		TimeoutSeconds: 10,
	})

	var sessionOut bytes.Buffer
	executor, _, cleanup, err := newAgentWithIO(
		client,
		config.OllamaConfig{},
		nil,
		config.LoggingConfig{},
		config.SandboxConfig{WorkerURL: workerURL, EngagementID: "default", TimeoutSeconds: 5},
		strings.NewReader("a\na\na\na\n"),
		&sessionOut,
	)
	if err != nil {
		t.Fatalf("newAgentWithIO() error = %v", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Fatalf("cleanup() error = %v", err)
		}
	}()

	reply, err := executor.Run(context.Background(), "Run live sandbox verification")
	if err != nil {
		t.Fatalf("executor.Run() error = %v", err)
	}
	if reply != "Live Docker sandbox lifecycle complete." {
		t.Fatalf("reply = %q", reply)
	}
	if len(toolOutputs) != 4 {
		t.Fatalf("expected 4 tool outputs, got %d: %#v", len(toolOutputs), toolOutputs)
	}
	if !strings.Contains(toolOutputs[0], "live_docker_ok") || !strings.Contains(toolOutputs[0], "/workspace") {
		t.Errorf("foreground sandbox output missing expected text: %s", toolOutputs[0])
	}
	if !strings.Contains(toolOutputs[1], `"status": "running"`) {
		t.Errorf("background start output unexpected: %s", toolOutputs[1])
	}
	if !strings.Contains(toolOutputs[2], "live_bg_stream") {
		t.Errorf("command_output missing background stdout: %s", toolOutputs[2])
	}
	if !strings.Contains(toolOutputs[3], `"status": "killed"`) {
		t.Errorf("kill_command output unexpected: %s", toolOutputs[3])
	}

	if err := cleanup(); err != nil {
		t.Fatalf("cleanup() error = %v", err)
	}

	rawAudit, err := os.ReadFile(filepath.Join(dir, "audits", "engagement-default.jsonl"))
	if err != nil {
		t.Fatalf("ReadFile(audit.jsonl) error = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawAudit)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 audit records, got %d:\n%s", len(lines), string(rawAudit))
	}
	for i, wantTool := range []string{"run_command", "run_command", "command_output", "kill_command"} {
		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
			t.Fatalf("audit line %d invalid JSON: %v", i, err)
		}
		if rec["tool"] != wantTool || rec["decision"] != "allowed" || rec["approval"] != "user_approved" || rec["execution"] != "success" {
			t.Errorf("audit line %d = %#v, want allowed/user_approved/success for %s", i, rec, wantTool)
		}
	}
}

func TestChatFullAccessModeAsksOnceAndRunsSubsequentCommandsWithoutPrompt(t *testing.T) {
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
			CommandID: fmt.Sprintf("cmd-%d", len(commands)),
			Status:    "completed",
			Stdout:    "ran:" + req.Command,
			ExitCode:  &exit0,
		})
	}))
	defer worker.Close()

	turn := 0
	mockOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		turn++
		w.Header().Set("Content-Type", "application/json")
		var msg ollama.Message
		switch turn {
		case 1:
			msg = ollama.Message{
				Role: ollama.RoleAssistant,
				ToolCalls: []ollama.ToolCall{
					{ID: "c1", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"id"}`)}},
					{ID: "c2", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"uname -a"}`)}},
					{ID: "c3", Function: ollama.FunctionCall{Name: "run_command", Arguments: json.RawMessage(`{"command":"ls","cwd":"../../etc"}`)}},
				},
			}
		default:
			msg = ollama.Message{Role: ollama.RoleAssistant, Content: "Completed full-access run."}
		}
		_ = json.NewEncoder(w).Encode(ollama.ChatResponse{Model: "test-model", Message: msg, Done: true})
	}))
	defer mockOllama.Close()

	client := ollama.NewClient(config.OllamaConfig{BaseURL: mockOllama.URL, DefaultModel: "test-model", TimeoutSeconds: 5})
	var sessionOut bytes.Buffer
	// Provide only ONE approval line ("a\n") for two permitted run_command calls.
	executor, _, cleanup, err := newAgentWithOptions(
		client,
		config.OllamaConfig{},
		nil,
		config.LoggingConfig{},
		config.SandboxConfig{WorkerURL: worker.URL, EngagementID: "default", TimeoutSeconds: 5},
		config.SecurityConfig{FullAccess: true},
		strings.NewReader("a\n"),
		&sessionOut,
		"",
	)
	if err != nil {
		t.Fatalf("newAgentWithOptions() error = %v", err)
	}

	reply, err := executor.Run(context.Background(), "Run two commands and verify policy")
	if closeErr := cleanup(); closeErr != nil {
		t.Fatalf("cleanup() error = %v", closeErr)
	}
	if err != nil {
		t.Fatalf("executor.Run() error = %v", err)
	}
	if reply != "Completed full-access run." {
		t.Fatalf("reply = %q", reply)
	}
	if len(commands) != 2 || commands[0] != "id" || commands[1] != "uname -a" {
		t.Fatalf("commands = %#v, want [id, uname -a]", commands)
	}

	rendered := sessionOut.String()
	if strings.Count(rendered, "TOOL APPROVAL") != 1 {
		t.Fatalf("expected exactly 1 approval prompt, got:\n%s", rendered)
	}

	rawAudit, err := os.ReadFile(filepath.Join(dir, "audits", "engagement-default.jsonl"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawAudit)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit lines, got %d:\n%s", len(lines), string(rawAudit))
	}
	wantApprovals := []string{"session_granted", "full_access_auto", "policy_blocked"}
	for i, want := range wantApprovals {
		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
			t.Fatalf("invalid audit line %d: %v", i, err)
		}
		if rec["approval"] != want {
			t.Errorf("audit line %d approval = %v, want %q", i, rec["approval"], want)
		}
	}

	// Verify /full-access REPL toggle works cleanly.
	var replOut bytes.Buffer
	_, err = runChatREPLWithIO(
		context.Background(),
		strings.NewReader("/full-access status\n/full-access off\n/full-access on\ny\n/full-access status\n/exit\n"),
		&replOut,
		executor,
		nil,
		5*time.Second,
	)
	if err != nil {
		t.Fatalf("runChatREPLWithIO() error = %v", err)
	}
	replText := replOut.String()
	for _, want := range []string{
		"Full access mode: ON",
		"Full access mode disabled",
		"Full access mode enabled for this session",
	} {
		if !strings.Contains(replText, want) {
			t.Errorf("REPL output missing %q:\n%s", want, replText)
		}
	}
}
