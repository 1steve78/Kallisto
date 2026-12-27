package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1steve78/mcp-hub/internal/security"
	"github.com/1steve78/mcp-hub/internal/tools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ToolExecutor runs a named tool through the central policy/approval/audit pipeline.
type ToolExecutor interface {
	Execute(ctx context.Context, callID, toolName string, rawArgs json.RawMessage) tools.Result
}

type serverSessionCtxKey struct{}

type mrtrApprovalCtxKey struct{}

type mrtrApprovalState struct {
	isRetry      bool
	stateErr     error
	elicitResult *mcp.ElicitResult
	pending      *mcp.ElicitParams
}

func withMRTRState(ctx context.Context, state *mrtrApprovalState) context.Context {
	if state == nil {
		return ctx
	}
	return context.WithValue(ctx, mrtrApprovalCtxKey{}, state)
}

func mrtrStateFromContext(ctx context.Context) *mrtrApprovalState {
	if ctx == nil {
		return nil
	}
	state, _ := ctx.Value(mrtrApprovalCtxKey{}).(*mrtrApprovalState)
	return state
}

const (
	pendingApprovalTTL = 5 * time.Minute
	maxPendingEntries  = 1024
)

type pendingApprovalEntry struct {
	session   *mcp.ServerSession
	toolName  string
	argsHash  [32]byte
	expiresAt time.Time
}

type pendingApprovalStore struct {
	mu      sync.Mutex
	entries map[string]pendingApprovalEntry
}

func newPendingApprovalStore() *pendingApprovalStore {
	return &pendingApprovalStore{
		entries: make(map[string]pendingApprovalEntry),
	}
}

func (s *pendingApprovalStore) put(session *mcp.ServerSession, toolName string, argsHash [32]byte) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate approval state token: %w", err)
	}
	token := hex.EncodeToString(raw[:])

	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	for k, v := range s.entries {
		if now.After(v.expiresAt) {
			delete(s.entries, k)
		}
	}
	if len(s.entries) >= maxPendingEntries {
		// Evict one arbitrary entry if capacity is reached after expiry cleanup.
		for k := range s.entries {
			delete(s.entries, k)
			break
		}
	}

	s.entries[token] = pendingApprovalEntry{
		session:   session,
		toolName:  toolName,
		argsHash:  argsHash,
		expiresAt: now.Add(pendingApprovalTTL),
	}
	return token, nil
}

func (s *pendingApprovalStore) consume(token string, session *mcp.ServerSession, toolName string, argsHash [32]byte) bool {
	if token == "" {
		return false
	}

	now := time.Now()
	s.mu.Lock()
	entry, ok := s.entries[token]
	if ok {
		delete(s.entries, token)
	}
	s.mu.Unlock()

	if !ok || now.After(entry.expiresAt) {
		return false
	}
	return entry.session == session && entry.toolName == toolName && entry.argsHash == argsHash
}

// WithServerSession attaches an active MCP ServerSession to ctx so downstream
// approval prompters can issue MCP elicitations when supported by the client.
func WithServerSession(ctx context.Context, session *mcp.ServerSession) context.Context {
	if session == nil {
		return ctx
	}
	return context.WithValue(ctx, serverSessionCtxKey{}, session)
}

// ServerSessionFromContext retrieves an active MCP ServerSession from ctx if present.
func ServerSessionFromContext(ctx context.Context) *mcp.ServerSession {
	if ctx == nil {
		return nil
	}
	ss, _ := ctx.Value(serverSessionCtxKey{}).(*mcp.ServerSession)
	return ss
}

// NewServer exposes all tools in registry over an MCP server, delegating every
// invocation through runner so MCP clients share the exact policy, approval,
// sandbox routing, and audit pipeline used by native chat sessions.
func NewServer(implName, implVersion string, registry *tools.Registry, runner ToolExecutor) (*mcp.Server, error) {
	if registry == nil {
		return nil, errors.New("tool registry cannot be nil")
	}
	if runner == nil {
		return nil, errors.New("tool runner cannot be nil")
	}
	if implName == "" {
		implName = "mcp-hub"
	}
	if implVersion == "" {
		implVersion = "0.1.0"
	}

	server := mcp.NewServer(&mcp.Implementation{
		Name:    implName,
		Version: implVersion,
	}, nil)

	pending := newPendingApprovalStore()
	var seq uint64
	defs := registry.Definitions()
	for _, def := range defs {
		rawSchema, err := json.Marshal(def.Function.Parameters)
		if err != nil {
			return nil, fmt.Errorf("marshal schema for tool %q: %w", def.Function.Name, err)
		}

		toolName := def.Function.Name
		server.AddTool(&mcp.Tool{
			Name:        toolName,
			Description: def.Function.Description,
			InputSchema: json.RawMessage(rawSchema),
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			callSeq := atomic.AddUint64(&seq, 1)
			callID := fmt.Sprintf("mcp-%d", callSeq)
			if req != nil && req.ID.IsValid() {
				callID = fmt.Sprintf("mcp-%v-%d", req.ID.Raw(), callSeq)
			}

			var rawArgs json.RawMessage
			if req != nil && req.Params != nil && len(bytes.TrimSpace(req.Params.Arguments)) > 0 {
				rawArgs = bytes.TrimSpace(req.Params.Arguments)
			} else {
				rawArgs = json.RawMessage("{}")
			}
			argsHash := canonicalArgsHash(rawArgs)

			var session *mcp.ServerSession
			if req != nil {
				session = req.Session
			}

			state := &mrtrApprovalState{}
			if req != nil && req.Params != nil && (len(req.Params.InputResponses) > 0 || req.Params.RequestState != "") {
				state.isRetry = true
				if !pending.consume(req.Params.RequestState, session, toolName, argsHash) {
					state.stateErr = security.ErrApprovalMismatch
				} else if rawResp, ok := req.Params.InputResponses["approval"]; ok {
					if er, ok := rawResp.(*mcp.ElicitResult); ok {
						state.elicitResult = er
					}
				}
			}

			callCtx := WithServerSession(ctx, session)
			callCtx = withMRTRState(callCtx, state)
			res := runner.Execute(callCtx, callID, toolName, rawArgs)
			if state.pending != nil {
				token, err := pending.put(session, toolName, argsHash)
				if err != nil {
					return &mcp.CallToolResult{
						Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}},
						IsError: true,
					}, nil
				}
				return &mcp.CallToolResult{
					InputRequests: mcp.InputRequestMap{"approval": state.pending},
					RequestState:  token,
				}, nil
			}
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: res.Content}},
				IsError: res.IsError,
			}, nil
		})
	}

	return server, nil
}

// ServeStdio runs server over standard input/output until ctx is cancelled or EOF.
func ServeStdio(ctx context.Context, server *mcp.Server) error {
	if server == nil {
		return errors.New("MCP server cannot be nil")
	}
	return server.Run(ctx, &mcp.StdioTransport{})
}

var approvalElicitSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"decision": map[string]any{
			"type":        "string",
			"title":       "Approval Decision",
			"description": "Enter 'allow' to approve once or 'deny' to reject",
			"enum":        []any{"allow", "deny"},
		},
	},
	"required": []any{"decision"},
}

type mcpApprovalPrompter struct {
	fallback security.ApprovalPrompter
}

// NewMCPApprovalPrompter creates an ApprovalPrompter that uses MCP Elicitation (SEP-2322
// multi-round-trip or legacy session elicitation) when the connected client advertises
// elicitation support, falls back to fallback (e.g. TTY), and otherwise fails closed
// with ErrNoApprovalPrompt.
func NewMCPApprovalPrompter(fallback security.ApprovalPrompter) security.ApprovalPrompter {
	return &mcpApprovalPrompter{fallback: fallback}
}

func (p *mcpApprovalPrompter) PromptApproval(ctx context.Context, req security.ApprovalRequest) (security.ApprovalDecision, error) {
	if state := mrtrStateFromContext(ctx); state != nil && state.isRetry {
		if state.stateErr != nil {
			return security.ApprovalDeny, state.stateErr
		}
		if state.elicitResult == nil {
			return security.ApprovalDeny, errors.New("missing MCP elicitation approval response (fail-closed)")
		}
		if state.elicitResult.Action == "accept" {
			if decision, ok := state.elicitResult.Content["decision"].(string); ok && strings.EqualFold(strings.TrimSpace(decision), "allow") {
				return security.ApprovalAllow, nil
			}
		}
		return security.ApprovalDeny, nil
	}

	if ss := ServerSessionFromContext(ctx); sessionSupportsElicitation(ss) {
		params := &mcp.ElicitParams{
			Mode:            "form",
			Message:         formatElicitMessage(req),
			RequestedSchema: approvalElicitSchema,
			Meta: mcp.Meta{
				"approval_request": req,
			},
		}
		if state := mrtrStateFromContext(ctx); state != nil {
			state.pending = params
			return security.ApprovalDeny, security.ErrApprovalPending
		}

		res, err := ss.Elicit(ctx, params)
		if err != nil {
			return security.ApprovalDeny, fmt.Errorf("MCP elicitation approval failed (fail-closed): %w", err)
		}
		if res != nil && res.Action == "accept" {
			if decision, ok := res.Content["decision"].(string); ok && strings.EqualFold(strings.TrimSpace(decision), "allow") {
				return security.ApprovalAllow, nil
			}
		}
		return security.ApprovalDeny, nil
	}

	if p.fallback != nil {
		return p.fallback.PromptApproval(ctx, req)
	}
	return security.ApprovalDeny, security.ErrNoApprovalPrompt
}

func sessionSupportsElicitation(ss *mcp.ServerSession) bool {
	if ss == nil {
		return false
	}
	initParams := ss.InitializeParams()
	return initParams != nil && initParams.Capabilities != nil && initParams.Capabilities.Elicitation != nil
}

func formatElicitMessage(req security.ApprovalRequest) string {
	argsJSON, _ := json.Marshal(req.Args)
	return fmt.Sprintf("Approve %s (%s, Risk: %s) in workspace %q? Args: %s",
		req.ToolName, req.Category, req.RiskLevel, req.Workspace, string(argsJSON))
}

func canonicalArgsHash(raw json.RawMessage) [32]byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err == nil {
		if err := dec.Decode(&struct{}{}); err == io.EOF {
			if canonical, err := json.Marshal(decoded); err == nil {
				return sha256.Sum256(canonical)
			}
		}
	}
	return sha256.Sum256(trimmed)
}
