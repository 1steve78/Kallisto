package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSandboxToolsRouteStrictlyThroughHTTPWorker(t *testing.T) {
	exit0 := 0
	exit137 := 137

	var seenRequests []string
	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRequests = append(seenRequests, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/execute":
			var req SandboxExecuteRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if req.Cwd == "../../etc" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(sandboxErrorBody{
					Code:  "path_escapes_workspace",
					Error: "path escapes workspace root",
				})
				return
			}
			if req.Background {
				w.WriteHeader(http.StatusAccepted)
				_ = json.NewEncoder(w).Encode(SandboxCommandResult{
					CommandID: "cmd-42",
					Status:    "running",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(SandboxCommandResult{
				CommandID: "cmd-41",
				Status:    "completed",
				Stdout:    "ok:" + req.Command,
				ExitCode:  &exit0,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/commands/cmd-42":
			_ = json.NewEncoder(w).Encode(SandboxCommandResult{
				CommandID: "cmd-42",
				Status:    "running",
				Stdout:    "line1\nline2\n",
				Stderr:    "warn1\n",
			})

		case r.Method == http.MethodPost && r.URL.Path == "/commands/cmd-42/kill":
			_ = json.NewEncoder(w).Encode(SandboxCommandResult{
				CommandID: "cmd-42",
				Status:    "killed",
				Stdout:    "line1\n",
				ExitCode:  &exit137,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/execute_tmux":
			var req SandboxTmuxRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			session := req.Session
			if session == "" {
				session = "default"
			}
			if req.Close {
				_ = json.NewEncoder(w).Encode(SandboxTmuxResult{
					Session:      session,
					Status:       "closed",
					SessionAlive: false,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(SandboxTmuxResult{
				Session:        session,
				Status:         "completed",
				Stdout:         "tmux:" + req.Command + " eng:" + req.Engagement,
				ExitCode:       &exit0,
				PromptDetected: !req.IsInput,
				SessionAlive:   true,
				Cwd:            "/workspace",
			})

		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(sandboxErrorBody{
				Code:  "command_not_found",
				Error: "unknown command id",
			})
		}
	}))
	defer worker.Close()

	client, err := NewSandboxClient(worker.URL)
	if err != nil {
		t.Fatalf("NewSandboxClient() error = %v", err)
	}

	runTool := NewRunCommandTool(client)
	statusTool := NewCommandStatusTool(client)
	outputTool := NewCommandOutputTool(client)
	killTool := NewKillCommandTool(client)

	// 1. Foreground execution
	res := runTool.Execute(context.Background(), json.RawMessage(`{"command":"echo hi","cwd":"sub","timeout":5}`))
	if res.IsError {
		t.Fatalf("run_command failed: %s", res.Content)
	}
	var runOut SandboxCommandResult
	if err := json.Unmarshal([]byte(res.Content), &runOut); err != nil {
		t.Fatalf("invalid run_command JSON: %v", err)
	}
	if runOut.CommandID != "cmd-41" || runOut.Stdout != "ok:echo hi" {
		t.Fatalf("unexpected run_command output: %#v", runOut)
	}

	// 2. Client-side cwd escape validation rejects before HTTP
	beforeCount := len(seenRequests)
	res = runTool.Execute(context.Background(), json.RawMessage(`{"command":"ls","cwd":"../../etc"}`))
	if !res.IsError || !strings.Contains(res.Content, "escapes") {
		t.Fatalf("expected cwd escape error, got %#v", res)
	}
	if len(seenRequests) != beforeCount {
		t.Fatalf("client sent HTTP request despite cwd escape: %v", seenRequests)
	}

	// 3. Background start + poll status + filtered output + kill
	res = runTool.Execute(context.Background(), json.RawMessage(`{"command":"sleep 10","background":true}`))
	if res.IsError || !strings.Contains(res.Content, `"cmd-42"`) {
		t.Fatalf("background run_command failed: %#v", res)
	}

	res = statusTool.Execute(context.Background(), json.RawMessage(`{"command_id":"cmd-42"}`))
	if res.IsError || !strings.Contains(res.Content, `"running"`) {
		t.Fatalf("command_status failed: %#v", res)
	}

	res = outputTool.Execute(context.Background(), json.RawMessage(`{"command_id":"cmd-42","stream":"stdout","tail_bytes":6}`))
	if res.IsError {
		t.Fatalf("command_output failed: %#v", res)
	}
	var outFiltered SandboxCommandResult
	if err := json.Unmarshal([]byte(res.Content), &outFiltered); err != nil {
		t.Fatalf("invalid command_output JSON: %v", err)
	}
	if outFiltered.Stdout != "line2\n" || outFiltered.Stderr != "" {
		t.Fatalf("unexpected filtered output: %#v", outFiltered)
	}

	res = killTool.Execute(context.Background(), json.RawMessage(`{"command_id":"cmd-42"}`))
	if res.IsError || !strings.Contains(res.Content, `"killed"`) {
		t.Fatalf("kill_command failed: %#v", res)
	}

	// 4. Malformed command_id fails before HTTP
	beforeCount = len(seenRequests)
	res = statusTool.Execute(context.Background(), json.RawMessage(`{"command_id":"../secret"}`))
	if !res.IsError {
		t.Fatalf("expected invalid command_id error, got %#v", res)
	}
	if len(seenRequests) != beforeCount {
		t.Fatalf("client sent HTTP request for invalid command_id: %v", seenRequests)
	}

	// 5. execute_tmux routes via POST /execute_tmux and validates session/cwd client-side
	tmuxTool := NewExecuteTmuxTool(client.WithEngagement("eng-s6"))
	res = tmuxTool.Execute(context.Background(), json.RawMessage(`{"session":"msf-1","command":"id","cwd":"sub","timeout":10}`))
	if res.IsError {
		t.Fatalf("execute_tmux failed: %s", res.Content)
	}
	var tmuxOut SandboxTmuxResult
	if err := json.Unmarshal([]byte(res.Content), &tmuxOut); err != nil {
		t.Fatalf("invalid execute_tmux JSON: %v", err)
	}
	if tmuxOut.Session != "msf-1" || !tmuxOut.PromptDetected || tmuxOut.Stdout != "tmux:id eng:eng-s6" {
		t.Fatalf("unexpected execute_tmux output: %#v", tmuxOut)
	}

	beforeCount = len(seenRequests)
	for _, badArgs := range []string{
		`{"session":"bad:0.1","command":"id"}`,
		`{"session":"ok","command":"id","cwd":"../../etc"}`,
	} {
		res = tmuxTool.Execute(context.Background(), json.RawMessage(badArgs))
		if !res.IsError {
			t.Fatalf("expected error for bad execute_tmux args %s, got %#v", badArgs, res)
		}
	}
	if len(seenRequests) != beforeCount {
		t.Fatalf("client sent HTTP request despite invalid execute_tmux args: %v", seenRequests)
	}

	res = tmuxTool.Execute(context.Background(), json.RawMessage(`{"session":"msf-1","close":true}`))
	if res.IsError || !strings.Contains(res.Content, `"closed"`) {
		t.Fatalf("execute_tmux close failed: %#v", res)
	}
}
