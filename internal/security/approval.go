package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrApprovalDenied      = errors.New("operation denied by user")
	ErrApprovalPending     = errors.New("approval input pending from client")
	ErrNoApprovalPrompt    = errors.New("approval required but no interactive prompt handler configured")
	ErrInvalidDecision     = errors.New("invalid or unknown approval decision")
	ErrInvalidCallID       = errors.New("tool call ID is required for authorization")
	ErrApprovalMismatch    = errors.New("approval token does not match call ID or arguments")
	ErrApprovalAlreadyUsed = errors.New("one-time approval token has already been consumed")
	ErrApprovalNotFound    = errors.New("no valid approval found for this tool call")
)

type RiskLevel string

const (
	RiskLow    RiskLevel = "LOW"
	RiskMedium RiskLevel = "MEDIUM"
	RiskHigh   RiskLevel = "HIGH"
)

type ApprovalDecision string

const (
	ApprovalAllow        ApprovalDecision = "ALLOW"
	ApprovalAllowSession ApprovalDecision = "ALLOW_SESSION"
	ApprovalDeny         ApprovalDecision = "DENY"
)

type ApprovalMode string

const (
	ApprovalModePrompt     ApprovalMode = "prompt"
	ApprovalModeFullAccess ApprovalMode = "full_access"
)

type ApprovalOutcome string

const (
	ApprovalOutcomeAutoAllowed    ApprovalOutcome = "auto_allowed"
	ApprovalOutcomeUserApproved   ApprovalOutcome = "user_approved"
	ApprovalOutcomeSessionGranted ApprovalOutcome = "session_granted"
	ApprovalOutcomeFullAccessAuto ApprovalOutcome = "full_access_auto"
	ApprovalOutcomeUserDenied     ApprovalOutcome = "user_denied"
	ApprovalOutcomePolicyBlocked  ApprovalOutcome = "policy_blocked"
)

type ApprovalRequest struct {
	CallID           string
	ToolName         string
	Category         PermissionCategory
	RiskLevel        RiskLevel
	Workspace        string
	Args             map[string]any
	Reason           string
	FullAccessPrompt bool
}

type ApprovalReceipt struct {
	CallID    string
	PayloadFP string
	GrantedAt time.Time
	consumed  bool
}

type ApprovalPrompter interface {
	PromptApproval(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error)
}

type ApprovalPromptFunc func(ctx context.Context, req ApprovalRequest) (bool, error)

type ApprovalManager struct {
	mu                sync.Mutex
	prompter          ApprovalPrompter
	mode              ApprovalMode
	fullAccessGranted bool
	receipts          map[string]*ApprovalReceipt // keyed by CallID
	usedCallIDs       map[string]struct{}
}

func NewApprovalManager(prompter ApprovalPrompter) *ApprovalManager {
	return NewApprovalManagerWithMode(prompter, ApprovalModePrompt)
}

func NewApprovalManagerWithMode(prompter ApprovalPrompter, mode ApprovalMode) *ApprovalManager {
	if mode != ApprovalModeFullAccess {
		mode = ApprovalModePrompt
	}
	return &ApprovalManager{
		prompter:    prompter,
		mode:        mode,
		receipts:    make(map[string]*ApprovalReceipt),
		usedCallIDs: make(map[string]struct{}),
	}
}

func (m *ApprovalManager) Mode() ApprovalMode {
	if m == nil {
		return ApprovalModePrompt
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mode
}

func (m *ApprovalManager) SetMode(mode ApprovalMode) {
	if m == nil {
		return
	}
	if mode != ApprovalModeFullAccess {
		mode = ApprovalModePrompt
	}
	m.mu.Lock()
	m.mode = mode
	m.mu.Unlock()
}

func (m *ApprovalManager) IsFullAccessGranted() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fullAccessGranted
}

func (m *ApprovalManager) SetFullAccess(enabled bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.fullAccessGranted = enabled
	m.mu.Unlock()
}

func (m *ApprovalManager) Authorize(ctx context.Context, callID string, req ToolRequest, eval EvaluationResult, workspaceRoot string) error {
	_, err := m.AuthorizeDetailed(ctx, callID, req, eval, workspaceRoot)
	return err
}

func (m *ApprovalManager) AuthorizeDetailed(ctx context.Context, callID string, req ToolRequest, eval EvaluationResult, workspaceRoot string) (ApprovalOutcome, error) {
	switch eval.Decision {
	case DecisionAllow:
		return ApprovalOutcomeAutoAllowed, nil

	case DecisionDeny:
		return ApprovalOutcomePolicyBlocked, fmt.Errorf("policy denied execution: %s", eval.Reason)

	case DecisionRequireApproval:
		if callID == "" {
			return ApprovalOutcomeUserDenied, ErrInvalidCallID
		}

		argsToBind := eval.SanitizedArgs
		if argsToBind == nil {
			argsToBind = req.Args
		}

		m.mu.Lock()
		if _, used := m.usedCallIDs[callID]; used {
			m.mu.Unlock()
			return ApprovalOutcomeUserDenied, ErrApprovalAlreadyUsed
		}
		if m.fullAccessGranted {
			if _, err := fingerprintInvocation(req.ToolName, workspaceRoot, argsToBind); err != nil {
				m.mu.Unlock()
				return ApprovalOutcomeUserDenied, fmt.Errorf("failed to bind approval arguments: %w", err)
			}
			m.usedCallIDs[callID] = struct{}{}
			m.mu.Unlock()
			return ApprovalOutcomeFullAccessAuto, nil
		}
		askOnceFullAccess := m.mode == ApprovalModeFullAccess
		m.mu.Unlock()

		receipt, grantSession, err := m.requestApprovalInternal(ctx, ApprovalRequest{
			CallID:           callID,
			ToolName:         req.ToolName,
			Category:         eval.Category,
			RiskLevel:        mapCategoryToRisk(eval.Category),
			Workspace:        workspaceRoot,
			Args:             argsToBind,
			Reason:           eval.Reason,
			FullAccessPrompt: askOnceFullAccess,
		})
		if err != nil {
			return ApprovalOutcomeUserDenied, err
		}
		if err := m.VerifyAndConsume(receipt.CallID, req.ToolName, workspaceRoot, argsToBind); err != nil {
			return ApprovalOutcomeUserDenied, err
		}

		if grantSession || askOnceFullAccess {
			m.mu.Lock()
			m.fullAccessGranted = true
			m.mu.Unlock()
			return ApprovalOutcomeSessionGranted, nil
		}
		return ApprovalOutcomeUserApproved, nil

	default:
		return ApprovalOutcomePolicyBlocked, fmt.Errorf("fail-closed on unknown policy decision: %q", eval.Decision)
	}
}

func (m *ApprovalManager) RequestApproval(ctx context.Context, req ApprovalRequest) (*ApprovalReceipt, error) {
	receipt, _, err := m.requestApprovalInternal(ctx, req)
	return receipt, err
}

func (m *ApprovalManager) requestApprovalInternal(ctx context.Context, req ApprovalRequest) (*ApprovalReceipt, bool, error) {
	if req.CallID == "" {
		return nil, false, ErrInvalidCallID
	}

	m.mu.Lock()
	if _, used := m.usedCallIDs[req.CallID]; used {
		m.mu.Unlock()
		return nil, false, ErrApprovalAlreadyUsed
	}
	m.mu.Unlock()

	if m.prompter == nil {
		return nil, false, ErrNoApprovalPrompt
	}
	decision, err := m.prompter.PromptApproval(ctx, req)
	if err != nil {

		return nil, false, fmt.Errorf("approval prompt failed (fail-closed): %w", err)
	}

	switch decision {
	case ApprovalAllow, ApprovalAllowSession:
		fp, err := fingerprintInvocation(req.ToolName, req.Workspace, req.Args)
		if err != nil {
			return nil, false, fmt.Errorf("failed to bind approval arguments: %w", err)
		}

		receipt := &ApprovalReceipt{
			CallID:    req.CallID,
			PayloadFP: fp,
			GrantedAt: time.Now().UTC(),
			consumed:  false,
		}

		m.mu.Lock()
		m.receipts[req.CallID] = receipt
		m.mu.Unlock()

		return receipt, decision == ApprovalAllowSession, nil

	case ApprovalDeny:
		return nil, false, ErrApprovalDenied
	default:
		return nil, false, fmt.Errorf("%w : %q", ErrInvalidDecision, decision)
	}
}

func (m *ApprovalManager) VerifyAndConsume(callID, toolName, workspace string, args map[string]any) error {
	if callID == "" {
		return ErrInvalidCallID
	}

	expectedFP, err := fingerprintInvocation(toolName, workspace, args)
	if err != nil {
		return fmt.Errorf("failed to verify invocation fingerpoint : %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	receipt, exists := m.receipts[callID]
	if !exists {
		if _, used := m.usedCallIDs[callID]; used {
			return ErrApprovalAlreadyUsed
		}
		return ErrApprovalNotFound
	}
	if receipt.consumed {
		m.usedCallIDs[callID] = struct{}{}
		return ErrApprovalAlreadyUsed
	}
	if receipt.PayloadFP != expectedFP {
		delete(m.receipts, callID)
		m.usedCallIDs[callID] = struct{}{}
		return ErrApprovalMismatch
	}

	receipt.consumed = true
	delete(m.receipts, callID)
	m.usedCallIDs[callID] = struct{}{}
	return nil

}

func fingerprintInvocation(toolName, Workspace string, args map[string]any) (string, error) {
	payload := struct {
		Tool      string         `json:"tool"`
		Workspace string         `json:"workspace"`
		Args      map[string]any `json:"args"`
	}{
		Tool:      toolName,
		Workspace: Workspace,
		Args:      args,
	}

	cannonicalBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	sum := sha256.Sum256(cannonicalBytes)
	return hex.EncodeToString(sum[:]), nil
}

func mapCategoryToRisk(cat PermissionCategory) RiskLevel {
	switch cat {
	case PermWrite:
		return RiskMedium
	case PermExecute, PermDelete, PermMCP:
		return RiskHigh
	default:
		return RiskLow
	}
}
