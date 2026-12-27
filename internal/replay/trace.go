package replay

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/1steve78/mcp-hub/internal/logging"
	"github.com/1steve78/mcp-hub/internal/ollama"
	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
)

const (
	TraceFormatVersion     = "1"
	EventKindModelResponse = "model_response"
	EventKindToolExecution = "tool_execution"
)

// Trace is a self-contained deterministic execution transcript recording every model
// response, policy decision, human approval outcome, and tool result in order.
type Trace struct {
	Version      string       `json:"version"`
	RunID        string       `json:"run_id"`
	RecordedAt   time.Time    `json:"recorded_at"`
	Engagement   string       `json:"engagement"`
	Source       string       `json:"source"`
	Model        string       `json:"model,omitempty"`
	Workspace    string       `json:"workspace,omitempty"`
	SystemPrompt string       `json:"system_prompt,omitempty"`
	UserPrompt   string       `json:"user_prompt,omitempty"`
	FinalReply   string       `json:"final_reply,omitempty"`
	Error        string       `json:"error,omitempty"`
	Events       []TraceEvent `json:"events"`
}

// TraceEvent captures a single ordered step inside a recorded run.
type TraceEvent struct {
	Seq            int                         `json:"seq"`
	Timestamp      time.Time                   `json:"timestamp"`
	Kind           string                      `json:"kind"`
	Iteration      int                         `json:"iteration,omitempty"`
	ModelMessage   *ollama.Message             `json:"model_message,omitempty"`
	CallID         string                      `json:"call_id,omitempty"`
	ToolName       string                      `json:"tool_name,omitempty"`
	Arguments      json.RawMessage             `json:"arguments,omitempty"`
	PolicyDecision security.Decision           `json:"policy_decision,omitempty"`
	PolicyCategory security.PermissionCategory `json:"policy_category,omitempty"`
	Approval       logging.AuditApproval       `json:"approval,omitempty"`
	Execution      logging.AuditExecution      `json:"execution,omitempty"`
	Result         *tools.Result               `json:"result,omitempty"`
	DurationMS     int64                       `json:"duration_ms,omitempty"`
	Reason         string                      `json:"reason,omitempty"`
	Error          string                      `json:"error,omitempty"`
}

// TraceSummary describes a saved trace file for CLI listing.
type TraceSummary struct {
	Path       string    `json:"path"`
	RunID      string    `json:"run_id"`
	Engagement string    `json:"engagement"`
	Source     string    `json:"source"`
	Model      string    `json:"model,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
	EventCount int       `json:"event_count"`
	UserPrompt string    `json:"user_prompt,omitempty"`
}

func generateRunID(now time.Time) string {
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	return fmt.Sprintf("run-%s-%s", now.UTC().Format("20060102T150405Z"), hex.EncodeToString(raw[:]))
}

// SaveTrace writes trace as formatted JSON, creating parent directories if required.
func SaveTrace(path string, trace *Trace) error {
	if trace == nil {
		return errors.New("trace cannot be nil")
	}
	cleaned := strings.TrimSpace(path)
	if cleaned == "" {
		return errors.New("trace output path cannot be empty")
	}
	cleaned = filepath.Clean(cleaned)

	dir := filepath.Dir(cleaned)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create trace directory %q: %w", dir, err)
		}
	}

	copyTrace := *trace
	if copyTrace.Version == "" {
		copyTrace.Version = TraceFormatVersion
	}
	if copyTrace.Events == nil {
		copyTrace.Events = []TraceEvent{}
	}

	encoded, err := json.MarshalIndent(copyTrace, "", "  ")
	if err != nil {
		return fmt.Errorf("encode trace JSON: %w", err)
	}
	encoded = append(encoded, '\n')

	tmp := cleaned + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return fmt.Errorf("write temporary trace %q: %w", tmp, err)
	}
	if err := os.Rename(tmp, cleaned); err != nil {
		_ = os.Remove(tmp)
		// Fallback for platforms where Rename over existing file fails.
		if writeErr := os.WriteFile(cleaned, encoded, 0o600); writeErr != nil {
			return fmt.Errorf("save trace %q: %w", cleaned, writeErr)
		}
	}
	return nil
}

// LoadTrace reads and validates a recorded trace file from path.
func LoadTrace(path string) (*Trace, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trace file %q: %w", path, err)
	}

	var trace Trace
	if err := json.Unmarshal(raw, &trace); err != nil {
		return nil, fmt.Errorf("parse trace JSON %q: %w", path, err)
	}
	if trace.Version != TraceFormatVersion {
		return nil, fmt.Errorf("unsupported trace version %q (want %q)", trace.Version, TraceFormatVersion)
	}
	if trace.Events == nil {
		trace.Events = []TraceEvent{}
	}
	return &trace, nil
}

// ListTraces returns saved replay trace summaries under replayDir sorted newest-first.
func ListTraces(replayDir string) ([]TraceSummary, error) {
	entries, err := os.ReadDir(replayDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read replay directory %q: %w", replayDir, err)
	}

	var out []TraceSummary
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		fullPath := filepath.Join(replayDir, entry.Name())
		tr, err := LoadTrace(fullPath)
		if err != nil {
			continue
		}
		out = append(out, TraceSummary{
			Path:       fullPath,
			RunID:      tr.RunID,
			Engagement: tr.Engagement,
			Source:     tr.Source,
			Model:      tr.Model,
			RecordedAt: tr.RecordedAt,
			EventCount: len(tr.Events),
			UserPrompt: tr.UserPrompt,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].RecordedAt.After(out[j].RecordedAt)
	})
	return out, nil
}

// CanonicalJSON normalizes JSON whitespace and map key ordering for deterministic comparison.
func CanonicalJSON(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "{}"
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err == nil {
		if err := dec.Decode(&struct{}{}); err == io.EOF {
			if canonical, err := json.Marshal(val); err == nil {
				return string(canonical)
			}
		}
	}
	return string(trimmed)
}
