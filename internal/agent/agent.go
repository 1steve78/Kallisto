package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

const DefaultMaxIterations = 5

var ErrMaxIterationsReached = errors.New("agent reached maximum tool-calling iterations without a final response")

// ChatProvider abstracts the LLM backend (Ollama in production, FakeProvider in tests).
type ChatProvider interface {
	Chat(ctx context.Context, messages []ollama.Message, toolDefs []tools.ToolDefinition) (ollama.Message, error)
}

// Hooks provides optional observability callbacks for CLI/UI output during the agent loop.
type Hooks struct {
	OnAssistantThought func(content string)
	OnToolCall         func(name string, args json.RawMessage)
	OnToolResult       func(name string, res tools.Result)
}

type SecurityConfig struct {
	Policy     *security.Policy
	Approvals  *security.ApprovalManager
	Audit      *logging.AuditLogger
	Engagement string
	Model      string
	Recorder   RunRecorder
}

// Agent coordinates multi-turn LLM reasoning and tool execution.
type Agent struct {
	provider      ChatProvider
	registry      *tools.Registry
	maxIterations int
	history       []ollama.Message
	hooks         Hooks
	systemPrompt  string
	security      SecurityConfig
	callSequence  uint64
}

// New creates a configured Agent instance.
func New(provider ChatProvider, registry *tools.Registry, systemPrompt string, hooks Hooks, securityConfig ...SecurityConfig) *Agent {
	var history []ollama.Message
	if systemPrompt != "" {
		history = append(history, ollama.Message{
			Role:    "system",
			Content: systemPrompt,
		})
	}
	var configuredSecurity SecurityConfig
	if len(securityConfig) > 0 {
		configuredSecurity = securityConfig[0]
	}
	return &Agent{
		provider:      provider,
		registry:      registry,
		maxIterations: DefaultMaxIterations,
		history:       history,
		hooks:         hooks,
		systemPrompt:  systemPrompt,
		security:      configuredSecurity,
	}
}

// Run processes a user message through the bounded tool-calling loop until a final text answer is produced.
func (a *Agent) Run(ctx context.Context, userPrompt string) (finalReply string, runErr error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}

	if a.security.Recorder != nil {
		a.security.Recorder.StartRun(a.security.Model, a.systemPrompt, userPrompt)
		defer func() {
			a.security.Recorder.FinishRun(finalReply, runErr)
		}()
	}

	a.history = append(a.history, ollama.Message{
		Role:    "user",
		Content: userPrompt,
	})

	toolDefs := a.registry.Definitions()

	for iteration := 1; iteration <= a.maxIterations; iteration++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		assistantMsg, err := a.provider.Chat(ctx, a.history, toolDefs)
		if err != nil {
			return "", fmt.Errorf("provider error on iteration %d: %w", iteration, err)
		}
		if a.security.Recorder != nil {
			a.security.Recorder.RecordModelResponse(iteration, assistantMsg)
		}

		// Record the assistant's turn (including any tool_calls) in conversation history.
		a.history = append(a.history, assistantMsg)

		// If no tool calls were requested, we have our final answer.
		if len(assistantMsg.ToolCalls) == 0 {
			return assistantMsg.Content, nil
		}

		// Optional hook if the model emitted reasoning text alongside tool_calls.
		if assistantMsg.Content != "" && a.hooks.OnAssistantThought != nil {
			a.hooks.OnAssistantThought(assistantMsg.Content)
		}

		// Execute every requested tool sequentially and append results to history.
		toolCtx := withIteration(ctx, iteration)
		for _, tc := range assistantMsg.ToolCalls {
			if err := ctx.Err(); err != nil {
				return "", err
			}

			toolName := tc.Function.Name
			if a.hooks.OnToolCall != nil {
				a.hooks.OnToolCall(toolName, tc.Function.Arguments)
			}

			res := a.executeSingleTool(toolCtx, tc)

			if a.hooks.OnToolResult != nil {
				a.hooks.OnToolResult(toolName, res)
			}

			// Format error clearly if IsError is true so the LLM can self-correct or explain.
			toolContent := res.Content
			if res.IsError {
				toolContent = "Error: " + res.Content
			}

			a.history = append(a.history, ollama.Message{
				Role:     "tool",
				Content:  toolContent,
				ToolName: toolName,
			})
		}
	}

	return "", fmt.Errorf("%w (%d)", ErrMaxIterationsReached, a.maxIterations)
}

type iterationCtxKey struct{}

func withIteration(ctx context.Context, iteration int) context.Context {
	return context.WithValue(ctx, iterationCtxKey{}, iteration)
}

func iterationFromContext(ctx context.Context) int {
	if ctx == nil {
		return 0
	}
	iter, _ := ctx.Value(iterationCtxKey{}).(int)
	return iter
}

func (a *Agent) executeSingleTool(ctx context.Context, tc ollama.ToolCall) tools.Result {
	return executeToolWithSecurity(ctx, a.registry, a.security, &a.callSequence, tc.ID, tc.Function.Name, tc.Function.Arguments)
}

// History returns a copy of the current conversation messages.
func (a *Agent) History() []ollama.Message {
	out := make([]ollama.Message, len(a.history))
	copy(out, a.history)
	return out
}

// ToolDefinitions returns the sorted definitions of all registered tools.
func (a *Agent) ToolDefinitions() []tools.ToolDefinition {
	if a.registry == nil {
		return nil
	}
	return a.registry.Definitions()
}

// ApprovalManager returns the configured ApprovalManager, if any.
func (a *Agent) ApprovalManager() *security.ApprovalManager {
	if a == nil {
		return nil
	}
	return a.security.Approvals
}

// Clear resets the agent to a new conversation while preserving its system prompt.
func (a *Agent) Clear() {
	a.history = nil
	if a.systemPrompt != "" {
		a.history = append(a.history, ollama.Message{
			Role:    "system",
			Content: a.systemPrompt,
		})
	}
}
