package security

import (
	"context"
	"errors"
	"testing"
)

type approvalTestPrompter struct {
	decision ApprovalDecision
	requests int
}

func (p *approvalTestPrompter) PromptApproval(context.Context, ApprovalRequest) (ApprovalDecision, error) {
	p.requests++
	return p.decision, nil
}

func TestApprovalIsOneTimeAndBoundToInvocation(t *testing.T) {
	prompter := &approvalTestPrompter{decision: ApprovalAllow}
	manager := NewApprovalManager(prompter)

	workspace, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy(workspace)

	req := ToolRequest{
		ToolName: "write_file",
		Args: map[string]any{
			"path":    "file.txt",
			"content": "hello",
		},
	}
	eval := policy.Evaluate(req)

	if err := manager.Authorize(context.Background(), "call-1", req, eval, workspace.Root()); err != nil {
		t.Fatalf("first authorization failed: %v", err)
	}

	if err := manager.Authorize(context.Background(), "call-1", req, eval, workspace.Root()); !errors.Is(err, ErrApprovalAlreadyUsed) {
		t.Fatalf("approval reuse error = %v, want %v", err, ErrApprovalAlreadyUsed)
	}
	if prompter.requests != 1 {
		t.Fatalf("prompt requests = %d, want 1", prompter.requests)
	}
}

func TestApprovalRejectsChangedArguments(t *testing.T) {
	prompter := &approvalTestPrompter{decision: ApprovalAllow}
	manager := NewApprovalManager(prompter)

	workspace, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy(workspace)

	originalReq := ToolRequest{
		ToolName: "write_file",
		Args: map[string]any{
			"path":    "file.txt",
			"content": "hello",
		},
	}
	eval := policy.Evaluate(originalReq)
	receipt, err := manager.RequestApproval(context.Background(), ApprovalRequest{
		CallID:    "call-change",
		ToolName:  originalReq.ToolName,
		Category:  eval.Category,
		RiskLevel: RiskMedium,
		Workspace: workspace.Root(),
		Args:      eval.SanitizedArgs,
	})
	if err != nil {
		t.Fatal(err)
	}

	changedArgs := map[string]any{
		"path":    "different.txt",
		"content": "changed",
	}
	err = manager.VerifyAndConsume(receipt.CallID, originalReq.ToolName, workspace.Root(), changedArgs)
	if !errors.Is(err, ErrApprovalMismatch) {
		t.Fatalf("changed arguments error = %v, want %v", err, ErrApprovalMismatch)
	}
}

func TestPolicyGatesRunCommandFamilyAndRejectsEscapingCwd(t *testing.T) {
	workspace, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy(workspace)

	for _, toolName := range []string{"run_command", "command_status", "command_output", "kill_command", "execute_tmux"} {
		eval := policy.Evaluate(ToolRequest{
			ToolName: toolName,
			Args:     map[string]any{"command": "echo hi", "command_id": "cmd-1"},
		})
		if eval.Decision != DecisionRequireApproval || eval.Category != PermExecute {
			t.Errorf("%s eval = %#v, want PermExecute + RequireApproval", toolName, eval)
		}
	}

	for _, badCwd := range []string{"../../etc", "/etc", `C:\Windows`, "../sibling"} {
		for _, toolName := range []string{"run_command", "execute_tmux"} {
			eval := policy.Evaluate(ToolRequest{
				ToolName: toolName,
				Args:     map[string]any{"command": "ls", "cwd": badCwd},
			})
			if eval.Decision != DecisionDeny {
				t.Errorf("%s cwd=%q eval = %#v, want DecisionDeny", toolName, badCwd, eval)
			}
		}
	}

	eval := policy.Evaluate(ToolRequest{
		ToolName: "run_command",
		Args:     map[string]any{"command": "ls", "cwd": "recon/sub"},
	})
	if eval.Decision != DecisionRequireApproval || eval.SanitizedArgs["cwd"] != "recon/sub" {
		t.Fatalf("valid sandbox cwd was altered or denied: %#v", eval)
	}
}
