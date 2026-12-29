package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

// ToolRunner enforces the central policy, HITL approval, execution, and audit
// pipeline over a tools.Registry for both the internal agent loop and mcp serve.
type ToolRunner struct {
	registry     *tools.Registry
	security     SecurityConfig
	callSequence uint64
}

// NewToolRunner creates a guarded tool runner bound to registry and securityConfig.
func NewToolRunner(registry *tools.Registry, securityConfig SecurityConfig) *ToolRunner {
	return &ToolRunner{
		registry: registry,
		security: securityConfig,
	}
}

// Execute runs toolName with rawArgs through policy evaluation, approval, execution, and audit logging.
func (r *ToolRunner) Execute(ctx context.Context, callID, toolName string, rawArgs json.RawMessage) tools.Result {
	if r == nil {
		return tools.Result{Content: "tool runner is not configured", IsError: true}
	}
	return executeToolWithSecurity(ctx, r.registry, r.security, &r.callSequence, callID, toolName, rawArgs)
}

func executeToolWithSecurity(
	ctx context.Context,
	registry *tools.Registry,
	sec SecurityConfig,
	seq *uint64,
	callID string,
	toolName string,
	rawArgs json.RawMessage,
) (result tools.Result) {
	started := time.Now()
	if callID == "" && seq != nil {
		callID = fmt.Sprintf("call-%d", atomic.AddUint64(seq, 1))
	}

	event := logging.AuditEvent{
		Event:      "tool_execution",
		Engagement: sec.Engagement,
		Tool:       toolName,
		CallID:     callID,
		Decision:   logging.DecisionLoggedDenied,
		Approval:   logging.ApprovalPolicyBlocked,
		Execution:  logging.ExecutionSkipped,
		SafeArgs:   make(map[string]any),
	}
	skipAudit := false
	policyDecision := security.DecisionDeny
	policyCategory := security.PermUnknown
	defer func() {
		event.Duration = time.Since(started)
		if event.Execution == logging.ExecutionSkipped {
			event.Execution = logging.ExecutionSkipped
		} else if result.IsError {
			event.Execution = logging.ExecutionFailure
		} else {
			event.Execution = logging.ExecutionSuccess
		}
		if event.Decision == "" {
			event.Decision = logging.DecisionLoggedDenied
		}
		if sec.Audit != nil && !skipAudit {
			sec.Audit.LogToolExecution(ctx, event)
		}
		if sec.Recorder != nil && !skipAudit {
			copiedArgs := json.RawMessage("{}")
			if len(rawArgs) > 0 {
				copiedArgs = append(json.RawMessage(nil), rawArgs...)
			}
			sec.Recorder.RecordToolExecution(ToolTraceEvent{
				Iteration:      iterationFromContext(ctx),
				CallID:         event.CallID,
				ToolName:       event.Tool,
				RawArgs:        copiedArgs,
				PolicyDecision: policyDecision,
				PolicyCategory: policyCategory,
				Approval:       event.Approval,
				Execution:      event.Execution,
				Result:         result,
				DurationMS:     event.Duration.Milliseconds(),
				Reason:         event.Reason,
				ErrorMsg:       event.ErrorMsg,
			})
		}
	}()

	if registry == nil {
		event.Reason = "tool registry is not configured"
		event.ErrorMsg = "tool registry is not configured"
		return tools.Result{
			Content: "tool registry is not configured",
			IsError: true,
		}
	}

	if _, err := registry.Get(toolName); err != nil {
		event.Reason = err.Error()
		event.ErrorMsg = err.Error()
		return tools.Result{
			Content: err.Error(),
			IsError: true,
		}
	}

	if sec.Policy == nil {
		event.Reason = "security policy is not configured"
		event.ErrorMsg = "security policy is not configured"
		return tools.Result{
			Content: "security policy is not configured",
			IsError: true,
		}
	}

	var args map[string]any
	if len(rawArgs) == 0 || string(rawArgs) == "null" {
		args = make(map[string]any)
	} else if !json.Valid(rawArgs) {
		event.Reason = "malformed JSON arguments"
		event.ErrorMsg = fmt.Sprintf("malformed JSON arguments for tool %q", toolName)
		return tools.Result{
			Content: fmt.Sprintf("malformed JSON arguments for tool %q", toolName),
			IsError: true,
		}
	} else if err := json.Unmarshal(rawArgs, &args); err != nil {
		event.Reason = "invalid JSON object arguments"
		event.ErrorMsg = err.Error()
		return tools.Result{
			Content: fmt.Sprintf("invalid JSON object arguments for tool %q: %v", toolName, err),
			IsError: true,
		}
	}

	eval := sec.Policy.Evaluate(security.ToolRequest{
		ToolName: toolName,
		Args:     args,
	})
	policyDecision = eval.Decision
	policyCategory = eval.Category
	event.Reason = eval.Reason
	event.SafeArgs = args
	if eval.SanitizedArgs != nil {
		event.SafeArgs = eval.SanitizedArgs
	}

	if eval.Decision == security.DecisionAllow {
		args = eval.SanitizedArgs
		event.Decision = logging.DecisionLoggedAllowed
		event.Approval = logging.ApprovalAutoAllowed
	}

	var approvalOutcome security.ApprovalOutcome
	if sec.Approvals != nil {
		var err error
		approvalOutcome, err = sec.Approvals.AuthorizeDetailed(
			ctx,
			callID,
			security.ToolRequest{ToolName: toolName, Args: args},
			eval,
			sec.Policy.WorkspaceRoot(),
		)
		if err != nil {
			if errors.Is(err, security.ErrApprovalPending) {
				skipAudit = true
				return tools.Result{Content: err.Error(), IsError: true}
			}
			event.ErrorMsg = err.Error()
			event.Decision = logging.DecisionLoggedDenied
			switch {
			case eval.Decision == security.DecisionDeny:
				event.Approval = logging.ApprovalPolicyBlocked
			case errors.Is(err, security.ErrApprovalDenied):
				event.Approval = logging.ApprovalUserDenied
			case errors.Is(err, security.ErrNoApprovalPrompt):
				event.Approval = logging.ApprovalPromptError
			default:
				event.Approval = logging.ApprovalPromptError
			}
			return tools.Result{Content: err.Error(), IsError: true}
		}
	} else if eval.Decision != security.DecisionAllow {
		event.ErrorMsg = fmt.Sprintf("policy denied execution: %s", eval.Reason)
		event.Decision = logging.DecisionLoggedDenied
		event.Approval = logging.ApprovalPolicyBlocked
		return tools.Result{
			Content: fmt.Sprintf("policy denied execution: %s", eval.Reason),
			IsError: true,
		}
	}

	if eval.Decision == security.DecisionRequireApproval {
		event.Decision = logging.DecisionLoggedAllowed
		switch approvalOutcome {
		case security.ApprovalOutcomeSessionGranted:
			event.Approval = logging.ApprovalSessionGranted
		case security.ApprovalOutcomeFullAccessAuto:
			event.Approval = logging.ApprovalFullAccessAuto
		default:
			event.Approval = logging.ApprovalUserApproved
		}
	}

	execArgs := rawArgs
	if eval.SanitizedArgs != nil {
		sanitized, err := json.Marshal(eval.SanitizedArgs)
		if err != nil {
			event.ErrorMsg = err.Error()
			return tools.Result{Content: fmt.Sprintf("failed to encode sanitized arguments: %v", err), IsError: true}
		}
		execArgs = sanitized
	}

	tool, _ := registry.Get(toolName)
	result = tool.Execute(ctx, execArgs)
	event.Execution = logging.ExecutionSuccess
	if result.IsError {
		event.Execution = logging.ExecutionFailure
		event.ErrorMsg = result.Content
	}
	return result
}
