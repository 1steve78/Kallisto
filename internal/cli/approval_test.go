package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/1steve78/mcp-hub/internal/security"
)

func TestTerminalPrompterDeniesOnEOF(t *testing.T) {
	var output bytes.Buffer
	prompter := NewTerminalPrompter(strings.NewReader(""), &output)

	decision, err := prompter.PromptApproval(context.Background(), security.ApprovalRequest{
		CallID:   "write-1",
		ToolName: "write_file",
		Category: security.PermWrite,
	})

	if err != nil {
		t.Fatalf("PromptApproval returned unexpected error: %v", err)
	}
	if decision != security.ApprovalDeny {
		t.Fatalf("decision = %q, want %q", decision, security.ApprovalDeny)
	}
	if !strings.Contains(output.String(), "EOF received. Denying operation") {
		t.Fatalf("EOF denial message missing from output: %q", output.String())
	}
}

func TestTerminalPrompterRetriesInvalidInputAndAllows(t *testing.T) {
	var output bytes.Buffer
	prompter := NewTerminalPrompter(strings.NewReader("maybe\na\n"), &output)

	decision, err := prompter.PromptApproval(context.Background(), security.ApprovalRequest{
		CallID:    "write-2",
		ToolName:  "write_file",
		Category:  security.PermWrite,
		RiskLevel: security.RiskMedium,
		Workspace: t.TempDir(),
		Args: map[string]any{
			"file":    "notes.txt",
			"content": "hello world",
		},
	})

	if err != nil {
		t.Fatalf("PromptApproval error = %v", err)
	}
	if decision != security.ApprovalAllow {
		t.Fatalf("decision = %q, want %q", decision, security.ApprovalAllow)
	}

	rendered := output.String()
	if !strings.Contains(rendered, `Invalid input "maybe"`) {
		t.Errorf("expected retry warning in output: %q", rendered)
	}
	if !strings.Contains(rendered, "Resource:  notes.txt") {
		t.Errorf("expected Resource line in output: %q", rendered)
	}
	if strings.Contains(rendered, "Arg [file]:") {
		t.Errorf("file arg was duplicated in extra args: %q", rendered)
	}
	if !strings.Contains(rendered, "Arg [content]: <11 bytes>") {
		t.Errorf("expected redacted byte count for content arg: %q", rendered)
	}
}

func TestTerminalPrompterHandlesUTF8BoxAlignment(t *testing.T) {
	var output bytes.Buffer
	prompter := NewTerminalPrompter(strings.NewReader("d\n"), &output)

	decision, err := prompter.PromptApproval(context.Background(), security.ApprovalRequest{
		CallID:    "mcp-1",
		ToolName:  "remote.tool",
		Category:  security.PermMCP,
		RiskLevel: security.RiskHigh,
		Args: map[string]any{
			"command": "echo — café 🚀 " + strings.Repeat("x", 60),
		},
	})

	if err != nil {
		t.Fatalf("PromptApproval error = %v", err)
	}
	if decision != security.ApprovalDeny {
		t.Fatalf("decision = %q, want %q", decision, security.ApprovalDeny)
	}
	if strings.Contains(output.String(), "Arg [command]:") {
		t.Errorf("command arg was duplicated in extra args: %q", output.String())
	}
	if !strings.Contains(output.String(), "...") {
		t.Errorf("expected truncated ellipsis for long resource line: %q", output.String())
	}
}

func TestTerminalPrompterFormatsExecuteAndCommandIDTargets(t *testing.T) {
	var output bytes.Buffer
	prompter := NewTerminalPrompter(strings.NewReader("a\na\n"), &output)

	decision, err := prompter.PromptApproval(context.Background(), security.ApprovalRequest{
		CallID:    "exec-1",
		ToolName:  "run_command",
		Category:  security.PermExecute,
		RiskLevel: security.RiskHigh,
		Args: map[string]any{
			"command": "uname -a",
			"cwd":     "sub",
			"timeout": 10,
		},
	})
	if err != nil || decision != security.ApprovalAllow {
		t.Fatalf("PromptApproval(run_command) = (%q, %v)", decision, err)
	}

	decision, err = prompter.PromptApproval(context.Background(), security.ApprovalRequest{
		CallID:    "kill-1",
		ToolName:  "kill_command",
		Category:  security.PermExecute,
		RiskLevel: security.RiskHigh,
		Args: map[string]any{
			"command_id": "cmd-9",
		},
	})
	if err != nil || decision != security.ApprovalAllow {
		t.Fatalf("PromptApproval(kill_command) = (%q, %v)", decision, err)
	}

	rendered := output.String()
	for _, want := range []string{
		"Action:    Execute Command (Risk: HIGH)",
		"Resource:  uname -a",
		"Arg [cwd]: \"sub\"",
		"Resource:  cmd-9",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("approval output missing %q:\n%s", want, rendered)
		}
	}
	if strings.Contains(rendered, "Arg [command_id]:") {
		t.Errorf("command_id duplicated in extra args:\n%s", rendered)
	}
}

func TestTerminalPrompterSupportsFullAccessChoices(t *testing.T) {
	t.Run("default prompt grants session full access on F", func(t *testing.T) {
		var output bytes.Buffer
		prompter := NewTerminalPrompter(strings.NewReader("f\n"), &output)

		decision, err := prompter.PromptApproval(context.Background(), security.ApprovalRequest{
			CallID:    "exec-f",
			ToolName:  "run_command",
			Category:  security.PermExecute,
			RiskLevel: security.RiskHigh,
			Args:      map[string]any{"command": "id"},
		})
		if err != nil || decision != security.ApprovalAllowSession {
			t.Fatalf("PromptApproval() = (%q, %v), want (%q, nil)", decision, err, security.ApprovalAllowSession)
		}
		rendered := output.String()
		if !strings.Contains(rendered, "[F] Full access") || !strings.Contains(rendered, "->Allowed (full access enabled for this session)") {
			t.Fatalf("unexpected full access output:\n%s", rendered)
		}
	})

	t.Run("full-access ask-once prompt grants session full access on A", func(t *testing.T) {
		var output bytes.Buffer
		prompter := NewTerminalPrompter(strings.NewReader("a\n"), &output)

		decision, err := prompter.PromptApproval(context.Background(), security.ApprovalRequest{
			CallID:           "exec-fa",
			ToolName:         "run_command",
			Category:         security.PermExecute,
			RiskLevel:        security.RiskHigh,
			Args:             map[string]any{"command": "id"},
			FullAccessPrompt: true,
		})
		if err != nil || decision != security.ApprovalAllowSession {
			t.Fatalf("PromptApproval() = (%q, %v), want (%q, nil)", decision, err, security.ApprovalAllowSession)
		}
		rendered := output.String()
		if !strings.Contains(rendered, "Full access (ask once for session)") || !strings.Contains(rendered, "[A] Allow & full access") {
			t.Fatalf("unexpected ask-once prompt output:\n%s", rendered)
		}
	})
}
