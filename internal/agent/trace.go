package agent

import (
	"encoding/json"

	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

// ToolTraceEvent captures one evaluated and executed (or blocked/denied) tool call
// for deterministic replay and structural diffing.
type ToolTraceEvent struct {
	Iteration      int
	CallID         string
	ToolName       string
	RawArgs        json.RawMessage
	PolicyDecision security.Decision
	PolicyCategory security.PermissionCategory
	Approval       logging.AuditApproval
	Execution      logging.AuditExecution
	Result         tools.Result
	DurationMS     int64
	Reason         string
	ErrorMsg       string
}

// RunRecorder receives every model response and tool execution decision in a run
// so sessions can be replayed deterministically and diffed later.
type RunRecorder interface {
	StartRun(model, systemPrompt, userPrompt string)
	RecordModelResponse(iteration int, msg ollama.Message)
	RecordToolExecution(ev ToolTraceEvent)
	FinishRun(finalReply string, runErr error)
}
