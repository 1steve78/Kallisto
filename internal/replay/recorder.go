package replay

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/1steve78/mcp-hub/internal/agent"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/tools"
)

// RecorderOptions configures how a Recorder tags and persists recorded traces.
type RecorderOptions struct {
	Engagement string
	Source     string
	Model      string
	Workspace  string
	Dir        string
	OutputPath string
}

// Recorder captures ordered model responses, policy decisions, approvals, and tool outputs.
// When Dir or OutputPath is configured, completed events persist to disk on execution and finish.
type Recorder struct {
	mu      sync.Mutex
	opts    RecorderOptions
	trace   *Trace
	outPath string
	hasRun  bool
}

// NewRecorder creates a trace recorder ready for Agent.Run or direct ToolRunner execution.
func NewRecorder(opts RecorderOptions) *Recorder {
	if strings.TrimSpace(opts.Engagement) == "" {
		opts.Engagement = "default"
	}
	if strings.TrimSpace(opts.Source) == "" {
		opts.Source = "chat"
	}
	r := &Recorder{opts: opts}
	r.resetLocked(opts.Model, "", "")
	return r
}

func (r *Recorder) resetLocked(model, systemPrompt, userPrompt string) {
	now := time.Now().UTC()
	if strings.TrimSpace(model) == "" {
		model = r.opts.Model
	}
	runID := generateRunID(now)
	r.trace = &Trace{
		Version:      TraceFormatVersion,
		RunID:        runID,
		RecordedAt:   now,
		Engagement:   r.opts.Engagement,
		Source:       r.opts.Source,
		Model:        model,
		Workspace:    r.opts.Workspace,
		SystemPrompt: systemPrompt,
		UserPrompt:   userPrompt,
		Events:       []TraceEvent{},
	}

	if trimmed := strings.TrimSpace(r.opts.OutputPath); trimmed != "" {
		r.outPath = filepath.Clean(trimmed)
	} else if dir := strings.TrimSpace(r.opts.Dir); dir != "" {
		r.outPath = filepath.Join(dir, runID+".json")
	} else {
		r.outPath = ""
	}
}

// StartRun starts a fresh trace run for one agent prompt lifecycle.
func (r *Recorder) StartRun(model, systemPrompt, userPrompt string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resetLocked(model, systemPrompt, userPrompt)
	r.hasRun = true
	_ = r.flushLocked()
}

// RecordModelResponse captures the LLM turn output before tool dispatch.
func (r *Recorder) RecordModelResponse(iteration int, msg ollama.Message) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	msgCopy := cloneMessage(msg)
	r.hasRun = true
	r.trace.Events = append(r.trace.Events, TraceEvent{
		Seq:          len(r.trace.Events) + 1,
		Timestamp:    time.Now().UTC(),
		Kind:         EventKindModelResponse,
		Iteration:    iteration,
		ModelMessage: &msgCopy,
	})
	_ = r.flushLocked()
}

// RecordToolExecution captures an audited tool evaluation, approval decision, and execution outcome.
func (r *Recorder) RecordToolExecution(ev agent.ToolTraceEvent) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.hasRun = true
	resCopy := tools.Result{
		Content: ev.Result.Content,
		IsError: ev.Result.IsError,
	}
	argsCopy := json.RawMessage("{}")
	if len(ev.RawArgs) > 0 {
		argsCopy = append(json.RawMessage(nil), ev.RawArgs...)
	}

	r.trace.Events = append(r.trace.Events, TraceEvent{
		Seq:            len(r.trace.Events) + 1,
		Timestamp:      time.Now().UTC(),
		Kind:           EventKindToolExecution,
		Iteration:      ev.Iteration,
		CallID:         ev.CallID,
		ToolName:       ev.ToolName,
		Arguments:      argsCopy,
		PolicyDecision: ev.PolicyDecision,
		PolicyCategory: ev.PolicyCategory,
		Approval:       ev.Approval,
		Execution:      ev.Execution,
		Result:         &resCopy,
		DurationMS:     ev.DurationMS,
		Reason:         ev.Reason,
		Error:          ev.ErrorMsg,
	})
	_ = r.flushLocked()
}

// FinishRun records the terminal reply or error and persists the trace.
func (r *Recorder) FinishRun(finalReply string, runErr error) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	r.hasRun = true
	r.trace.FinalReply = finalReply
	if runErr != nil {
		r.trace.Error = runErr.Error()
	}
	_ = r.flushLocked()
}

// Snapshot returns a deep copy of the recorded trace in memory.
func (r *Recorder) Snapshot() *Trace {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.trace == nil {
		return nil
	}
	cp := *r.trace
	cp.Events = append([]TraceEvent(nil), r.trace.Events...)
	return &cp
}

// OutputPath returns the destination path where this run's trace is saved, or "".
func (r *Recorder) OutputPath() string {
	if r == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.outPath
}

// Close flushes the trace cleanly if any events were recorded.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasRun || len(r.trace.Events) == 0 && r.trace.UserPrompt == "" {
		return nil
	}
	return r.flushLocked()
}

func (r *Recorder) flushLocked() error {
	if strings.TrimSpace(r.outPath) == "" || r.trace == nil {
		return nil
	}
	return SaveTrace(r.outPath, r.trace)
}

func cloneMessage(msg ollama.Message) ollama.Message {
	cp := msg
	if len(msg.ToolCalls) > 0 {
		cp.ToolCalls = make([]ollama.ToolCall, len(msg.ToolCalls))
		for i, tc := range msg.ToolCalls {
			cp.ToolCalls[i] = tc
			if len(tc.Function.Arguments) > 0 {
				cp.ToolCalls[i].Function.Arguments = append(json.RawMessage(nil), tc.Function.Arguments...)
			}
		}
	}
	return cp
}
