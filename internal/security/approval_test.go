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

type queuedPrompter struct {
	decisions []ApprovalDecision
	requests  []ApprovalRequest
	idx       int
}

func (p *queuedPrompter) PromptApproval(_ context.Context, req ApprovalRequest) (ApprovalDecision, error) {
	p.requests = append(p.requests, req)
	i := p.idx
	p.idx++
	if i < len(p.decisions) {
		return p.decisions[i], nil
	}
	return ApprovalDeny, nil
}

func TestApprovalManagerSessionFullAccessAsksOnceAndPreservesPolicyDenials(t *testing.T) {
	workspace, err := NewWorkspace(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy(workspace)

	t.Run("interactive ApprovalAllowSession grants full access for subsequent permitted calls", func(t *testing.T) {
		prompter := &queuedPrompter{decisions: []ApprovalDecision{ApprovalAllowSession}}
		manager := NewApprovalManager(prompter)

		req1 := ToolRequest{ToolName: "run_command", Args: map[string]any{"command": "id"}}
		outcome, err := manager.AuthorizeDetailed(context.Background(), "c1", req1, policy.Evaluate(req1), workspace.Root())
		if err != nil || outcome != ApprovalOutcomeSessionGranted {
			t.Fatalf("call 1 = (%q, %v), want (%q, nil)", outcome, err, ApprovalOutcomeSessionGranted)
		}
		if !manager.IsFullAccessGranted() || len(prompter.requests) != 1 || prompter.requests[0].FullAccessPrompt {
			t.Fatalf("unexpected prompter state after call 1: granted=%v reqs=%#v", manager.IsFullAccessGranted(), prompter.requests)
		}

		// Subsequent permitted command runs without calling prompter again.
		req2 := ToolRequest{ToolName: "run_command", Args: map[string]any{"command": "uname -a"}}
		outcome, err = manager.AuthorizeDetailed(context.Background(), "c2", req2, policy.Evaluate(req2), workspace.Root())
		if err != nil || outcome != ApprovalOutcomeFullAccessAuto {
			t.Fatalf("call 2 = (%q, %v), want (%q, nil)", outcome, err, ApprovalOutcomeFullAccessAuto)
		}
		if len(prompter.requests) != 1 {
			t.Fatalf("prompter was called %d times, want 1", len(prompter.requests))
		}

		// Policy denials (delete_file and escaping cwd) stay strictly blocked.
		delReq := ToolRequest{ToolName: "delete_file", Args: map[string]any{"path": "a.txt"}}
		if outcome, err := manager.AuthorizeDetailed(context.Background(), "c3", delReq, policy.Evaluate(delReq), workspace.Root()); err == nil || outcome != ApprovalOutcomePolicyBlocked {
			t.Fatalf("delete_file = (%q, %v), want PolicyBlocked", outcome, err)
		}
		escReq := ToolRequest{ToolName: "run_command", Args: map[string]any{"command": "ls", "cwd": "../../etc"}}
		if outcome, err := manager.AuthorizeDetailed(context.Background(), "c4", escReq, policy.Evaluate(escReq), workspace.Root()); err == nil || outcome != ApprovalOutcomePolicyBlocked {
			t.Fatalf("escaping cwd = (%q, %v), want PolicyBlocked", outcome, err)
		}
	})

	t.Run("ApprovalModeFullAccess asks once even when user returns ApprovalAllow, and deny keeps full access disabled", func(t *testing.T) {
		prompter := &queuedPrompter{decisions: []ApprovalDecision{ApprovalDeny, ApprovalAllow}}
		manager := NewApprovalManagerWithMode(prompter, ApprovalModeFullAccess)

		req1 := ToolRequest{ToolName: "run_command", Args: map[string]any{"command": "whoami"}}
		if _, err := manager.AuthorizeDetailed(context.Background(), "c1", req1, policy.Evaluate(req1), workspace.Root()); !errors.Is(err, ErrApprovalDenied) {
			t.Fatalf("denied call 1 error = %v, want ErrApprovalDenied", err)
		}
		if manager.IsFullAccessGranted() {
			t.Fatal("denied call unexpectedly granted session full access")
		}

		req2 := ToolRequest{ToolName: "run_command", Args: map[string]any{"command": "id"}}
		outcome, err := manager.AuthorizeDetailed(context.Background(), "c2", req2, policy.Evaluate(req2), workspace.Root())
		if err != nil || outcome != ApprovalOutcomeSessionGranted {
			t.Fatalf("call 2 = (%q, %v), want (%q, nil)", outcome, err, ApprovalOutcomeSessionGranted)
		}
		if len(prompter.requests) != 2 || !prompter.requests[1].FullAccessPrompt {
			t.Fatalf("expected FullAccessPrompt=true on ask-once prompts, got %#v", prompter.requests)
		}

		req3 := ToolRequest{ToolName: "command_status", Args: map[string]any{"command_id": "cmd-1"}}
		outcome, err = manager.AuthorizeDetailed(context.Background(), "c3", req3, policy.Evaluate(req3), workspace.Root())
		if err != nil || outcome != ApprovalOutcomeFullAccessAuto {
			t.Fatalf("call 3 = (%q, %v), want (%q, nil)", outcome, err, ApprovalOutcomeFullAccessAuto)
		}
		if len(prompter.requests) != 2 {
			t.Fatalf("prompter was called %d times, want 2", len(prompter.requests))
		}
	})
}
