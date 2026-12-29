package replay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/1steve78/mcp-hub/internal/agent"
	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

type ReplayMode string

const (
	ModeStub ReplayMode = "stub"
	ModeLive ReplayMode = "live"
)

// ReplayOptions controls how a recorded Trace is re-executed and compared.
type ReplayOptions struct {
	Mode                ReplayMode
	Registry            *tools.Registry
	Workspace           *security.Workspace
	Audit               *logging.AuditLogger
	InteractivePrompter security.ApprovalPrompter
	SaveOutputPath      string
}

// ReplayReport contains the original trace, newly captured replay trace, and structural diff.
type ReplayReport struct {
	Mode     ReplayMode  `json:"mode"`
	Original *Trace      `json:"original"`
	Replayed *Trace      `json:"replayed"`
	Diff     *DiffResult `json:"diff"`
	Passed   bool        `json:"passed"`
}

// Replay re-executes a recorded trace cleanly through the real agent/policy/approval pipeline.
// In ModeStub (default), recorded model responses, approvals, and tool outputs are replayed
// offline with zero external LLM or container dependencies. In ModeLive, model responses and
// approvals stay pinned while Registry tools re-execute live for real-world verification/diffing.
func Replay(ctx context.Context, trace *Trace, opts ReplayOptions) (*ReplayReport, error) {
	if trace == nil {
		return nil, errors.New("trace cannot be nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	mode := opts.Mode
	if mode == "" {
		mode = ModeStub
	}
	if mode != ModeStub && mode != ModeLive {
		return nil, fmt.Errorf("unsupported replay mode %q (want 'stub' or 'live')", mode)
	}

	ws := opts.Workspace
	if ws == nil {
		if trace.Workspace != "" {
			if existingWS, err := security.NewWorkspace(trace.Workspace); err == nil {
				ws = existingWS
			}
		}
		if ws == nil {
			if mode == ModeLive {
				return nil, errors.New("live replay requires a valid workspace")
			}
			tmpDir, err := os.MkdirTemp("", "mcp-hub-replay-*")
			if err != nil {
				return nil, fmt.Errorf("create replay temp workspace: %w", err)
			}
			defer os.RemoveAll(tmpDir)
			ws, err = security.NewWorkspace(tmpDir)
			if err != nil {
				return nil, fmt.Errorf("initialize replay workspace: %w", err)
			}
		}
	}

	var reg *tools.Registry
	switch mode {
	case ModeStub:
		var err error
		reg, err = buildStubRegistry(trace, opts.Registry)
		if err != nil {
			return nil, err
		}
	case ModeLive:
		if opts.Registry == nil {
			return nil, errors.New("live replay requires a populated tool registry")
		}
		reg = opts.Registry
	}

	prompter := opts.InteractivePrompter
	if prompter == nil {
		prompter = newReplayPrompter(trace)
	}

	policy := security.DefaultPolicy(ws)
	approvals := security.NewApprovalManager(prompter)
	recorder := NewRecorder(RecorderOptions{
		Engagement: trace.Engagement,
		Source:     trace.Source,
		Model:      trace.Model,
		Workspace:  ws.Root(),
		OutputPath: opts.SaveOutputPath,
	})

	secCfg := agent.SecurityConfig{
		Policy:     policy,
		Approvals:  approvals,
		Audit:      opts.Audit,
		Engagement: trace.Engagement,
		Model:      trace.Model,
		Recorder:   recorder,
	}

	modelEvents := filterEvents(trace.Events, EventKindModelResponse)
	toolEvents := filterEvents(trace.Events, EventKindToolExecution)

	if len(modelEvents) > 0 && trace.Source != "mcp_serve" {
		provider := newReplayChatProvider(modelEvents)
		ag := agent.New(provider, reg, trace.SystemPrompt, agent.Hooks{}, secCfg)
		_, _ = ag.Run(ctx, trace.UserPrompt)
	} else {
		runner := agent.NewToolRunner(reg, secCfg)
		recorder.StartRun(trace.Model, trace.SystemPrompt, trace.UserPrompt)
		var lastErr error
		for i, ev := range toolEvents {
			callID := ev.CallID
			if callID == "" {
				callID = fmt.Sprintf("replay-%d", i+1)
			}
			res := runner.Execute(ctx, callID, ev.ToolName, ev.Arguments)
			if res.IsError {
				lastErr = errors.New(res.Content)
			}
		}
		recorder.FinishRun(trace.FinalReply, lastErr)
	}

	replayed := recorder.Snapshot()
	if opts.SaveOutputPath != "" {
		if err := SaveTrace(opts.SaveOutputPath, replayed); err != nil {
			return nil, fmt.Errorf("save replayed trace: %w", err)
		}
	}

	diff := DiffTraces(trace, replayed)
	return &ReplayReport{
		Mode:     mode,
		Original: trace,
		Replayed: replayed,
		Diff:     diff,
		Passed:   diff.Identical,
	}, nil
}

func filterEvents(events []TraceEvent, kind string) []TraceEvent {
	var out []TraceEvent
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

type replayChatProvider struct {
	mu     sync.Mutex
	events []TraceEvent
	idx    int
}

func newReplayChatProvider(events []TraceEvent) *replayChatProvider {
	return &replayChatProvider{events: events}
}

func (p *replayChatProvider) Chat(_ context.Context, _ []ollama.Message, _ []tools.ToolDefinition) (ollama.Message, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.idx >= len(p.events) {
		return ollama.Message{}, fmt.Errorf("replay exhausted after %d recorded model response(s)", len(p.events))
	}
	ev := p.events[p.idx]
	p.idx++
	if ev.ModelMessage == nil {
		return ollama.Message{}, fmt.Errorf("recorded model response at seq %d is nil", ev.Seq)
	}
	return cloneMessage(*ev.ModelMessage), nil
}

type recordedApproval struct {
	toolName string
	rawArgs  map[string]any
	decision security.ApprovalDecision
	err      error
}

type replayPrompter struct {
	mu    sync.Mutex
	items []recordedApproval
	idx   int
}

func newReplayPrompter(trace *Trace) *replayPrompter {
	var items []recordedApproval
	for _, ev := range trace.Events {
		if ev.Kind != EventKindToolExecution {
			continue
		}
		var argsMap map[string]any
		if len(ev.Arguments) > 0 {
			_ = json.Unmarshal(ev.Arguments, &argsMap)
		}
		switch ev.Approval {
		case logging.ApprovalUserApproved:
			items = append(items, recordedApproval{
				toolName: ev.ToolName,
				rawArgs:  argsMap,
				decision: security.ApprovalAllow,
			})
		case logging.ApprovalSessionGranted:
			items = append(items, recordedApproval{
				toolName: ev.ToolName,
				rawArgs:  argsMap,
				decision: security.ApprovalAllowSession,
			})
		case logging.ApprovalUserDenied:
			items = append(items, recordedApproval{
				toolName: ev.ToolName,
				rawArgs:  argsMap,
				decision: security.ApprovalDeny,
			})
		case logging.ApprovalPromptError:
			items = append(items, recordedApproval{
				toolName: ev.ToolName,
				rawArgs:  argsMap,
				decision: security.ApprovalDeny,
				err:      security.ErrNoApprovalPrompt,
			})
		case logging.ApprovalFullAccessAuto:
			// Subsequent operations authorized by session full access do not re-prompt.
		}
	}
	return &replayPrompter{items: items}
}

func (p *replayPrompter) PromptApproval(_ context.Context, req security.ApprovalRequest) (security.ApprovalDecision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.idx >= len(p.items) {
		return security.ApprovalDeny, fmt.Errorf("replay divergence: unexpected approval prompt for %q", req.ToolName)
	}
	item := p.items[p.idx]
	p.idx++
	if item.toolName != req.ToolName {
		return security.ApprovalDeny, fmt.Errorf("replay divergence: approval tool = %q, want %q", req.ToolName, item.toolName)
	}
	if item.err != nil {
		return security.ApprovalDeny, item.err
	}
	return item.decision, nil
}

type stubToolQueue struct {
	mu    sync.Mutex
	items []TraceEvent
	idx   int
}

type stubTool struct {
	name   string
	schema tools.ParametersSchema
	desc   string
	queue  *stubToolQueue
}

func (s *stubTool) Name() string                   { return s.name }
func (s *stubTool) Description() string            { return s.desc }
func (s *stubTool) Schema() tools.ParametersSchema { return s.schema }
func (s *stubTool) Execute(_ context.Context, _ json.RawMessage) tools.Result {
	s.queue.mu.Lock()
	defer s.queue.mu.Unlock()

	if s.queue.idx >= len(s.queue.items) {
		return tools.Result{
			Content: fmt.Sprintf("replay divergence: no recorded execution left for %q", s.name),
			IsError: true,
		}
	}
	ev := s.queue.items[s.queue.idx]
	s.queue.idx++
	if ev.ToolName != s.name {
		return tools.Result{
			Content: fmt.Sprintf("replay divergence: called tool %q, expected %q", s.name, ev.ToolName),
			IsError: true,
		}
	}
	if ev.Result == nil {
		return tools.Result{}
	}
	return tools.Result{
		Content: ev.Result.Content,
		IsError: ev.Result.IsError,
	}
}

func buildStubRegistry(trace *Trace, schemaSource *tools.Registry) (*tools.Registry, error) {
	reg := tools.NewRegistry()
	queues := make(map[string]*stubToolQueue)

	for _, ev := range trace.Events {
		if ev.Kind != EventKindToolExecution {
			continue
		}
		// Skip tools that failed lookup as unregistered on the original run.
		if ev.PolicyDecision == security.DecisionDeny &&
			ev.PolicyCategory == security.PermUnknown &&
			strings.Contains(ev.Error, "not registered") {
			continue
		}
		// Only queue invocations that actually reached tool execution (allow/user_approved).
		q, exists := queues[ev.ToolName]
		if !exists {
			q = &stubToolQueue{}
			queues[ev.ToolName] = q

			desc := "Recorded tool for deterministic replay"
			schema := tools.NewObjectSchema(map[string]tools.Property{})
			if schemaSource != nil {
				if realTool, err := schemaSource.Get(ev.ToolName); err == nil {
					desc = realTool.Description()
					schema = realTool.Schema()
				}
			}
			if err := reg.Register(&stubTool{
				name:   ev.ToolName,
				desc:   desc,
				schema: schema,
				queue:  q,
			}); err != nil {
				return nil, fmt.Errorf("register stub tool %q: %w", ev.ToolName, err)
			}
		}

		if ev.Execution == logging.ExecutionSuccess || ev.Execution == logging.ExecutionFailure {
			q.items = append(q.items, ev)
		}
	}

	return reg, nil
}
