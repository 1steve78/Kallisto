package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/1steve78/mcp-hub/internal/security"
)

const (
	defaultSandboxRequestTimeout = 45 * time.Second
	maxSandboxResponseBytes      = 2 * 1024 * 1024
)

// SandboxExecuteRequest matches the sandbox worker POST /execute payload.
type SandboxExecuteRequest struct {
	Command    string `json:"command"`
	Timeout    *int   `json:"timeout,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
	Engagement string `json:"engagement,omitempty"`
	Background bool   `json:"background,omitempty"`
}

// SandboxTmuxRequest matches the sandbox worker POST /execute_tmux payload.
type SandboxTmuxRequest struct {
	Session    string `json:"session,omitempty"`
	Command    string `json:"command"`
	Timeout    *int   `json:"timeout,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
	Engagement string `json:"engagement,omitempty"`
	IsInput    bool   `json:"is_input,omitempty"`
	Close      bool   `json:"close,omitempty"`
}

// SandboxCommandResult represents the status and captured output of a sandboxed command.
type SandboxCommandResult struct {
	CommandID  string `json:"command_id"`
	Status     string `json:"status"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   *int   `json:"exit_code"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	DurationMS uint64 `json:"duration_ms"`
}

// SandboxTmuxResult represents the result of a persistent tmux session step.
type SandboxTmuxResult struct {
	Session        string `json:"session"`
	Status         string `json:"status"`
	Stdout         string `json:"stdout"`
	ExitCode       *int   `json:"exit_code"`
	PromptDetected bool   `json:"prompt_detected"`
	TimedOut       bool   `json:"timed_out"`
	Truncated      bool   `json:"truncated"`
	SessionAlive   bool   `json:"session_alive"`
	Cwd            string `json:"cwd"`
	DurationMS     uint64 `json:"duration_ms"`
}

type sandboxErrorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// SandboxClient routes command execution, polling, and termination strictly over HTTP
// to the isolated sandbox worker container; it never executes commands on the host.
type SandboxClient struct {
	baseURL    string
	engagement string
	httpClient *http.Client
}

// NewSandboxClient constructs an HTTP client targeting the sandbox worker base URL.
func NewSandboxClient(workerURL string) (*SandboxClient, error) {
	trimmed := strings.TrimSpace(workerURL)
	if trimmed == "" {
		return nil, fmt.Errorf("sandbox worker URL cannot be empty")
	}

	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid sandbox worker URL %q: must be an http or https URL", workerURL)
	}

	return &SandboxClient{
		baseURL:    strings.TrimRight(trimmed, "/"),
		httpClient: &http.Client{},
	}, nil
}

// WithEngagement returns a shallow copy of the client pinned to engagementID
// (`/workspace/engagement-<id>` inside the sandbox container).
func (c *SandboxClient) WithEngagement(engagementID string) *SandboxClient {
	if c == nil {
		return nil
	}
	clone := *c
	clone.engagement = strings.TrimSpace(engagementID)
	return &clone
}

// Execute submits a command to the sandbox worker via POST /execute.
func (c *SandboxClient) Execute(ctx context.Context, req SandboxExecuteRequest) (*SandboxCommandResult, error) {
	if strings.TrimSpace(req.Command) == "" {
		return nil, fmt.Errorf("command cannot be empty")
	}
	if req.Timeout != nil && *req.Timeout <= 0 {
		return nil, fmt.Errorf("timeout must be greater than 0 seconds")
	}
	if err := security.ValidateSandboxCwd(req.Cwd); err != nil {
		return nil, err
	}
	if c.engagement != "" {
		req.Engagement = c.engagement
	}

	var out SandboxCommandResult
	if err := c.doJSON(ctx, http.MethodPost, "/execute", c.requestTimeout(req.Timeout), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ExecuteTmux executes a command, interactive input, poll, or close operation on a
// persistent tmux session inside the sandbox worker via POST /execute_tmux.
func (c *SandboxClient) ExecuteTmux(ctx context.Context, req SandboxTmuxRequest) (*SandboxTmuxResult, error) {
	session, err := validateTmuxSessionID(req.Session)
	if err != nil {
		return nil, err
	}
	req.Session = session
	if req.Timeout != nil && *req.Timeout <= 0 {
		return nil, fmt.Errorf("timeout must be greater than 0 seconds")
	}
	if err := security.ValidateSandboxCwd(req.Cwd); err != nil {
		return nil, err
	}
	if c.engagement != "" {
		req.Engagement = c.engagement
	}

	var out SandboxTmuxResult
	if err := c.doJSON(ctx, http.MethodPost, "/execute_tmux", c.requestTimeout(req.Timeout), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *SandboxClient) requestTimeout(timeoutSecs *int) time.Duration {
	httpTimeout := defaultSandboxRequestTimeout
	if timeoutSecs != nil {
		requested := time.Duration(*timeoutSecs)*time.Second + 10*time.Second
		if requested > httpTimeout {
			httpTimeout = requested
		}
	}
	return httpTimeout
}

// CommandStatus fetches the current status and output of a sandbox command via GET /commands/{id}.
func (c *SandboxClient) CommandStatus(ctx context.Context, commandID string) (*SandboxCommandResult, error) {
	id, err := validateCommandID(commandID)
	if err != nil {
		return nil, err
	}

	var out SandboxCommandResult
	if err := c.doJSON(ctx, http.MethodGet, "/commands/"+url.PathEscape(id), defaultSandboxRequestTimeout, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// KillCommand terminates a running sandbox command via POST /commands/{id}/kill.
func (c *SandboxClient) KillCommand(ctx context.Context, commandID string) (*SandboxCommandResult, error) {
	id, err := validateCommandID(commandID)
	if err != nil {
		return nil, err
	}

	var out SandboxCommandResult
	if err := c.doJSON(ctx, http.MethodPost, "/commands/"+url.PathEscape(id)+"/kill", defaultSandboxRequestTimeout, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *SandboxClient) doJSON(ctx context.Context, method, endpointPath string, timeout time.Duration, body any, out any) error {
	if c == nil || c.httpClient == nil {
		return fmt.Errorf("sandbox client is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode sandbox request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(reqCtx, method, c.baseURL+endpointPath, bodyReader)
	if err != nil {
		return fmt.Errorf("build sandbox request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("sandbox worker request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxSandboxResponseBytes))
	if err != nil {
		return fmt.Errorf("read sandbox response: %w", err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		var errBody sandboxErrorBody
		if json.Unmarshal(respBytes, &errBody) == nil && errBody.Error != "" {
			if errBody.Code != "" {
				return fmt.Errorf("sandbox worker error (%d %s): %s", resp.StatusCode, errBody.Code, errBody.Error)
			}
			return fmt.Errorf("sandbox worker error (%d): %s", resp.StatusCode, errBody.Error)
		}
		return fmt.Errorf("sandbox worker returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	if out != nil {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode sandbox response: %w", err)
		}
	}
	return nil
}

func validateCommandID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", fmt.Errorf("command_id cannot be empty")
	}
	if strings.ContainsAny(id, `/\?#`) || strings.Contains(id, "..") {
		return "", fmt.Errorf("invalid command_id %q", raw)
	}
	return id, nil
}

func validateTmuxSessionID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", nil
	}
	if len(id) > 32 {
		return "", fmt.Errorf("invalid session %q: exceeds 32 characters", raw)
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return "", fmt.Errorf("invalid session %q: must contain only ASCII letters, digits, '-' or '_'", raw)
		}
	}
	return id, nil
}

func decodeSandboxArgs(toolName string, raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("arguments for %q must be a JSON object", toolName)
	}
	var check map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &check); err != nil || check == nil {
		return fmt.Errorf("invalid arguments for %q: expected JSON object", toolName)
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("invalid arguments for %q: %w", toolName, err)
	}
	return nil
}

func formatSandboxResult(res *SandboxCommandResult) Result {
	return formatSandboxJSON(res)
}

func formatSandboxJSON(v any) Result {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return Result{
			Content: fmt.Sprintf("failed to format sandbox output: %v", err),
			IsError: true,
		}
	}
	return Result{Content: string(raw)}
}

// RunCommandTool executes shell commands exclusively inside the sandbox worker container.
type RunCommandTool struct {
	client *SandboxClient
}

func NewRunCommandTool(client *SandboxClient) *RunCommandTool {
	return &RunCommandTool{client: client}
}

func (t *RunCommandTool) Name() string { return "run_command" }

func (t *RunCommandTool) Description() string {
	return "Execute a shell command inside the isolated sandbox container (/workspace). Supports optional timeout, relative cwd, and background execution."
}

func (t *RunCommandTool) Schema() ParametersSchema {
	return NewObjectSchema(map[string]Property{
		"command": {
			Type:        "string",
			Description: "Shell command to run inside the sandbox container",
		},
		"cwd": {
			Type:        "string",
			Description: "Optional working directory relative to /workspace",
		},
		"timeout": {
			Type:        "integer",
			Description: "Optional timeout in seconds (1-300)",
		},
		"background": {
			Type:        "boolean",
			Description: "If true, start in background and return immediately with command_id",
		},
	}, "command")
}

func (t *RunCommandTool) Execute(ctx context.Context, rawArgs json.RawMessage) Result {
	if t.client == nil {
		return Result{Content: "sandbox client is not configured", IsError: true}
	}

	var args SandboxExecuteRequest
	if err := decodeSandboxArgs(t.Name(), rawArgs, &args); err != nil {
		return Result{Content: err.Error(), IsError: true}
	}

	res, err := t.client.Execute(ctx, args)
	if err != nil {
		return Result{Content: err.Error(), IsError: true}
	}
	return formatSandboxResult(res)
}

// CommandStatusTool polls status and output for a sandbox command by ID.
type CommandStatusTool struct {
	client *SandboxClient
}

func NewCommandStatusTool(client *SandboxClient) *CommandStatusTool {
	return &CommandStatusTool{client: client}
}

func (t *CommandStatusTool) Name() string { return "command_status" }

func (t *CommandStatusTool) Description() string {
	return "Check the execution status, exit code, and current output of a sandbox command by command_id."
}

func (t *CommandStatusTool) Schema() ParametersSchema {
	return NewObjectSchema(map[string]Property{
		"command_id": {
			Type:        "string",
			Description: "Command ID returned by run_command",
		},
	}, "command_id")
}

func (t *CommandStatusTool) Execute(ctx context.Context, rawArgs json.RawMessage) Result {
	if t.client == nil {
		return Result{Content: "sandbox client is not configured", IsError: true}
	}

	var args struct {
		CommandID string `json:"command_id"`
	}
	if err := decodeSandboxArgs(t.Name(), rawArgs, &args); err != nil {
		return Result{Content: err.Error(), IsError: true}
	}

	res, err := t.client.CommandStatus(ctx, args.CommandID)
	if err != nil {
		return Result{Content: err.Error(), IsError: true}
	}
	return formatSandboxResult(res)
}

// CommandOutputTool reads stdout/stderr output for a sandbox command by ID.
type CommandOutputTool struct {
	client *SandboxClient
}

func NewCommandOutputTool(client *SandboxClient) *CommandOutputTool {
	return &CommandOutputTool{client: client}
}

func (t *CommandOutputTool) Name() string { return "command_output" }

func (t *CommandOutputTool) Description() string {
	return "Read stdout and/or stderr from a running or finished sandbox command by command_id."
}

func (t *CommandOutputTool) Schema() ParametersSchema {
	return NewObjectSchema(map[string]Property{
		"command_id": {
			Type:        "string",
			Description: "Command ID returned by run_command",
		},
		"stream": {
			Type:        "string",
			Description: "Which stream to return (default: both)",
			Enum:        []string{"both", "stdout", "stderr"},
		},
		"tail_bytes": {
			Type:        "integer",
			Description: "Optional maximum trailing bytes to return per selected stream",
		},
	}, "command_id")
}

func (t *CommandOutputTool) Execute(ctx context.Context, rawArgs json.RawMessage) Result {
	if t.client == nil {
		return Result{Content: "sandbox client is not configured", IsError: true}
	}

	var args struct {
		CommandID string `json:"command_id"`
		Stream    string `json:"stream"`
		TailBytes *int   `json:"tail_bytes"`
	}
	if err := decodeSandboxArgs(t.Name(), rawArgs, &args); err != nil {
		return Result{Content: err.Error(), IsError: true}
	}

	stream := strings.ToLower(strings.TrimSpace(args.Stream))
	if stream == "" {
		stream = "both"
	}
	if stream != "both" && stream != "stdout" && stream != "stderr" {
		return Result{
			Content: fmt.Sprintf("invalid stream %q: must be 'both', 'stdout', or 'stderr'", args.Stream),
			IsError: true,
		}
	}
	if args.TailBytes != nil && *args.TailBytes <= 0 {
		return Result{Content: "tail_bytes must be greater than 0", IsError: true}
	}

	res, err := t.client.CommandStatus(ctx, args.CommandID)
	if err != nil {
		return Result{Content: err.Error(), IsError: true}
	}

	filtered := *res
	switch stream {
	case "stdout":
		filtered.Stderr = ""
	case "stderr":
		filtered.Stdout = ""
	}
	if args.TailBytes != nil {
		limit := *args.TailBytes
		if len(filtered.Stdout) > limit {
			filtered.Stdout = filtered.Stdout[len(filtered.Stdout)-limit:]
		}
		if len(filtered.Stderr) > limit {
			filtered.Stderr = filtered.Stderr[len(filtered.Stderr)-limit:]
		}
	}
	return formatSandboxResult(&filtered)
}

// KillCommandTool terminates a running sandbox command by ID via POST /commands/{id}/kill.
type KillCommandTool struct {
	client *SandboxClient
}

func NewKillCommandTool(client *SandboxClient) *KillCommandTool {
	return &KillCommandTool{client: client}
}

func (t *KillCommandTool) Name() string { return "kill_command" }

func (t *KillCommandTool) Description() string {
	return "Terminate a running sandbox command inside the container by command_id."
}

func (t *KillCommandTool) Schema() ParametersSchema {
	return NewObjectSchema(map[string]Property{
		"command_id": {
			Type:        "string",
			Description: "Command ID of the sandbox process to terminate",
		},
	}, "command_id")
}

func (t *KillCommandTool) Execute(ctx context.Context, rawArgs json.RawMessage) Result {
	if t.client == nil {
		return Result{Content: "sandbox client is not configured", IsError: true}
	}

	var args struct {
		CommandID string `json:"command_id"`
	}
	if err := decodeSandboxArgs(t.Name(), rawArgs, &args); err != nil {
		return Result{Content: err.Error(), IsError: true}
	}

	res, err := t.client.KillCommand(ctx, args.CommandID)
	if err != nil {
		return Result{Content: err.Error(), IsError: true}
	}
	return formatSandboxResult(res)
}

// ExecuteTmuxTool runs commands or interactive REPL inputs in a persistent sandbox tmux session.
type ExecuteTmuxTool struct {
	client *SandboxClient
}

func NewExecuteTmuxTool(client *SandboxClient) *ExecuteTmuxTool {
	return &ExecuteTmuxTool{client: client}
}

func (t *ExecuteTmuxTool) Name() string { return "execute_tmux" }

func (t *ExecuteTmuxTool) Description() string {
	return "Run a command or interactive REPL input inside a persistent tmux terminal session in the sandbox container (/workspace). Preserves shell state (cd, env) and supports interactive tools (e.g. msfconsole, python3)."
}

func (t *ExecuteTmuxTool) Schema() ParametersSchema {
	return NewObjectSchema(map[string]Property{
		"session": {
			Type:        "string",
			Description: "Optional persistent tmux session name (ASCII letters, digits, '-' or '_'; default: 'default')",
		},
		"command": {
			Type:        "string",
			Description: "Command or input to send to the session (or 'C-c'/'C-d'/'C-z' to interrupt, or empty string to poll)",
		},
		"is_input": {
			Type:        "boolean",
			Description: "Set true to send interactive input to a running process or REPL without waiting for a shell PS1 exit marker",
		},
		"cwd": {
			Type:        "string",
			Description: "Optional initial working directory relative to /workspace when creating a new session",
		},
		"timeout": {
			Type:        "integer",
			Description: "Optional wait timeout in seconds (1-300, default: 15)",
		},
		"close": {
			Type:        "boolean",
			Description: "If true, terminate and remove the named tmux session cleanly",
		},
	})
}

func (t *ExecuteTmuxTool) Execute(ctx context.Context, rawArgs json.RawMessage) Result {
	if t.client == nil {
		return Result{Content: "sandbox client is not configured", IsError: true}
	}

	var args SandboxTmuxRequest
	if err := decodeSandboxArgs(t.Name(), rawArgs, &args); err != nil {
		return Result{Content: err.Error(), IsError: true}
	}

	res, err := t.client.ExecuteTmux(ctx, args)
	if err != nil {
		return Result{Content: err.Error(), IsError: true}
	}
	return formatSandboxJSON(res)
}

// NewSandboxTools returns the complete sandbox command execution tool family.
func NewSandboxTools(client *SandboxClient) []Tool {
	return []Tool{
		NewRunCommandTool(client),
		NewCommandStatusTool(client),
		NewCommandOutputTool(client),
		NewKillCommandTool(client),
		NewExecuteTmuxTool(client),
	}
}
