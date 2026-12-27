package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/tools"
)

func TestPerEngagementAuditAndDeterministicReplayCLI(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	if err := os.WriteFile(filepath.Join(dir, "scope.txt"), []byte("scope-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Setup mock Ollama + mock sandbox worker
	engDirAlpha := filepath.Join(dir, "engagements", "engagement-alpha")
	if err := os.MkdirAll(engDirAlpha, 0o755); err != nil {
		t.Fatal(err)
	}

	mockOllama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": "test-model"}},
			})
		case "/api/chat":
			var req ollama.ChatRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			var msg ollama.Message
			hasTool := false
			for _, m := range req.Messages {
				if m.Role == ollama.RoleTool {
					hasTool = true
					break
				}
			}
			if !hasTool {
				msg = ollama.Message{
					Role: ollama.RoleAssistant,
					ToolCalls: []ollama.ToolCall{{
						ID: "c1",
						Function: ollama.FunctionCall{
							Name:      "read_file",
							Arguments: json.RawMessage(`{"path":"scope.txt"}`),
						},
					}},
				}
			} else {
				lastContent := req.Messages[len(req.Messages)-1].Content
				msg = ollama.Message{
					Role:    ollama.RoleAssistant,
					Content: "Read scope: " + lastContent,
				}
			}
			_ = json.NewEncoder(w).Encode(ollama.ChatResponse{
				Model:   "test-model",
				Message: msg,
				Done:    true,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOllama.Close()

	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		exit0 := 0
		_ = json.NewEncoder(w).Encode(tools.SandboxCommandResult{
			CommandID: "cmd-1",
			Status:    "completed",
			Stdout:    "ok",
			ExitCode:  &exit0,
		})
	}))
	defer worker.Close()

	cfgYAML := `ollama:
  base_url: "` + mockOllama.URL + `"
  default_model: "test-model"
  timeout_seconds: 10
sandbox:
  worker_url: "` + worker.URL + `"
  engagement_id: "default"
  timeout_seconds: 5
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Run chat scoped to engagement "alpha" with explicit replay trace path
	traceAlpha := filepath.Join(dir, "replays", "engagement-alpha", "alpha-run.json")
	out, err := process([]string{"chat", "--engagement", "alpha", "--replay-out", traceAlpha, "Inspect scope"})
	if err != nil {
		t.Fatalf("process(chat --engagement alpha) error = %v", err)
	}
	if out != "Read scope: scope-v1" {
		t.Fatalf("chat reply = %q, want 'Read scope: scope-v1'", out)
	}

	// Verify per-engagement audit log routed to ./audits/engagement-alpha.jsonl with engagement tag
	auditAlpha, err := os.ReadFile(filepath.Join(dir, "audits", "engagement-alpha.jsonl"))
	if err != nil {
		t.Fatalf("expected engagement-alpha audit log: %v", err)
	}
	if !strings.Contains(string(auditAlpha), `"engagement":"alpha"`) {
		t.Fatalf("audit log missing engagement tag:\n%s", string(auditAlpha))
	}

	// Run a second engagement "beta" and confirm separate audit file
	if _, err := process([]string{"chat", "--engagement", "beta", "Inspect beta"}); err != nil {
		t.Fatalf("process(chat --engagement beta) error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audits", "engagement-beta.jsonl")); err != nil {
		t.Fatalf("expected separate engagement-beta audit log: %v", err)
	}

	// 2. replay list / show / run (stub) / diff (identical)
	listOut, err := process([]string{"replay", "list", "--engagement", "alpha"})
	if err != nil || !strings.Contains(listOut, "alpha-run.json") {
		t.Fatalf("replay list = %q, err=%v", listOut, err)
	}

	showOut, err := process([]string{"replay", "show", traceAlpha})
	if err != nil || !strings.Contains(showOut, "read_file") || !strings.Contains(showOut, "Read scope: scope-v1") {
		t.Fatalf("replay show = %q, err=%v", showOut, err)
	}

	recordedStub := filepath.Join(dir, "stub-replayed.json")
	runStubOut, err := process([]string{"replay", "run", "--record", recordedStub, traceAlpha})
	if err != nil || !strings.Contains(runStubOut, "IDENTICAL") {
		t.Fatalf("replay run (stub) = %q, err=%v", runStubOut, err)
	}

	diffSameOut, err := process([]string{"replay", "diff", traceAlpha, recordedStub})
	if err != nil || !strings.Contains(diffSameOut, "IDENTICAL") {
		t.Fatalf("replay diff (identical) = %q, err=%v", diffSameOut, err)
	}

	// 3. replay run --mode live after workspace file change catches drift
	if err := os.WriteFile(filepath.Join(engDirAlpha, "scope.txt"), []byte("scope-v2-live"), 0o644); err != nil {
		t.Fatal(err)
	}
	recordedLive := filepath.Join(dir, "live-replayed.json")
	liveOut, err := process([]string{"replay", "run", "--mode", "live", "--engagement", "alpha", "--record", recordedLive, traceAlpha})
	if err == nil || !strings.Contains(liveOut, "DIVERGED") {
		t.Fatalf("expected drift error on live replay after scope.txt change; out=%q err=%v", liveOut, err)
	}

	diffDriftOut, err := process([]string{"replay", "diff", "--allow-drift", traceAlpha, recordedLive})
	if err != nil || !strings.Contains(diffDriftOut, "scope-v2-live") {
		t.Fatalf("replay diff --allow-drift unexpected: out=%q err=%v", diffDriftOut, err)
	}
}
