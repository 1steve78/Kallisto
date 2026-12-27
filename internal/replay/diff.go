package replay

import (
	"fmt"
	"strings"

	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/tools"
)

// DiffResult summarizes deterministic structural comparisons between two Trace files.
type DiffResult struct {
	Identical     bool       `json:"identical"`
	OriginalRunID string     `json:"original_run_id"`
	ComparedRunID string     `json:"compared_run_id"`
	Diffs         []StepDiff `json:"diffs,omitempty"`
}

// StepDiff describes a single semantic difference between two execution traces.
type StepDiff struct {
	Index    int    `json:"index"`
	Field    string `json:"field"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

// DiffTraces compares two recorded runs across prompt, final output, model turns,
// policy/approval decisions, tool arguments, and tool execution results.
func DiffTraces(expected, actual *Trace) *DiffResult {
	res := &DiffResult{
		Identical: true,
	}
	if expected != nil {
		res.OriginalRunID = expected.RunID
	}
	if actual != nil {
		res.ComparedRunID = actual.RunID
	}
	if expected == nil || actual == nil {
		res.Diffs = append(res.Diffs, StepDiff{
			Index:    -1,
			Field:    "trace",
			Expected: fmt.Sprintf("%v", expected != nil),
			Actual:   fmt.Sprintf("%v", actual != nil),
		})
		res.Identical = false
		return res
	}

	addDiff := func(idx int, field, want, got string) {
		if want == got {
			return
		}
		res.Identical = false
		res.Diffs = append(res.Diffs, StepDiff{
			Index:    idx,
			Field:    field,
			Expected: want,
			Actual:   got,
		})
	}

	addDiff(-1, "user_prompt", expected.UserPrompt, actual.UserPrompt)
	addDiff(-1, "source", expected.Source, actual.Source)
	addDiff(-1, "final_reply", expected.FinalReply, actual.FinalReply)
	addDiff(-1, "error", expected.Error, actual.Error)

	shared := len(expected.Events)
	if len(actual.Events) < shared {
		shared = len(actual.Events)
	}
	if len(expected.Events) != len(actual.Events) {
		addDiff(-1, "event_count", fmt.Sprintf("%d", len(expected.Events)), fmt.Sprintf("%d", len(actual.Events)))
	}

	for i := 0; i < shared; i++ {
		we := expected.Events[i]
		ge := actual.Events[i]
		addDiff(i, "kind", we.Kind, ge.Kind)
		if we.Kind != ge.Kind {
			continue
		}

		switch we.Kind {
		case EventKindModelResponse:
			addDiff(i, "model_response.iteration", fmt.Sprintf("%d", we.Iteration), fmt.Sprintf("%d", ge.Iteration))
			addDiff(i, "model_response.content", msgContent(we.ModelMessage), msgContent(ge.ModelMessage))
			addDiff(i, "model_response.tool_calls", canonicalToolCalls(we.ModelMessage), canonicalToolCalls(ge.ModelMessage))

		case EventKindToolExecution:
			addDiff(i, "tool_execution.tool", we.ToolName, ge.ToolName)
			addDiff(i, "tool_execution.arguments", CanonicalJSON(we.Arguments), CanonicalJSON(ge.Arguments))
			addDiff(i, "tool_execution.policy", string(we.PolicyDecision), string(ge.PolicyDecision))
			addDiff(i, "tool_execution.approval", string(we.Approval), string(ge.Approval))
			addDiff(i, "tool_execution.execution", string(we.Execution), string(ge.Execution))
			addDiff(i, "tool_execution.result", formatToolResult(we.Result), formatToolResult(ge.Result))
		}
	}

	return res
}

// FormatDiff renders a human-readable summary of a DiffResult.
func FormatDiff(res *DiffResult) string {
	if res == nil {
		return "No comparison result available."
	}
	var b strings.Builder
	status := "IDENTICAL"
	if !res.Identical {
		status = fmt.Sprintf("DIVERGED (%d difference(s))", len(res.Diffs))
	}
	fmt.Fprintf(&b, "Replay Diff [%s vs %s]: %s\n", res.OriginalRunID, res.ComparedRunID, status)
	for _, d := range res.Diffs {
		scope := "run"
		if d.Index >= 0 {
			scope = fmt.Sprintf("step #%d", d.Index+1)
		}
		fmt.Fprintf(&b, "- %s (%s):\n  expected: %s\n  actual:   %s\n", scope, d.Field, d.Expected, d.Actual)
	}
	return strings.TrimRight(b.String(), "\n")
}

func msgContent(m *ollama.Message) string {
	if m == nil {
		return ""
	}
	return m.Content
}

func canonicalToolCalls(m *ollama.Message) string {
	if m == nil || len(m.ToolCalls) == 0 {
		return "[]"
	}
	parts := make([]string, len(m.ToolCalls))
	for i, tc := range m.ToolCalls {
		parts[i] = fmt.Sprintf("%s(%s)", tc.Function.Name, CanonicalJSON(tc.Function.Arguments))
	}
	return strings.Join(parts, "; ")
}

func formatToolResult(r *tools.Result) string {
	if r == nil {
		return "<nil>"
	}
	return fmt.Sprintf("is_error=%t content=%q", r.IsError, r.Content)
}
