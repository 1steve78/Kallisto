package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/1steve78/mcp-hub/internal/config"
	"github.com/1steve78/mcp-hub/internal/security"
)

const (
	doctorStatusPass = "pass"
	doctorStatusFail = "fail"
)

type doctorCheck struct {
	Name            string `json:"name"`
	Status          string `json:"status"`
	Detail          string `json:"detail"`
	HostPath        string `json:"host_path,omitempty"`
	URL             string `json:"url,omitempty"`
	WorkerWorkspace string `json:"worker_workspace,omitempty"`
	DurationMS      int64  `json:"duration_ms,omitempty"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Passed int           `json:"passed"`
	Total  int           `json:"total"`
	Checks []doctorCheck `json:"checks"`
}

type workerVPNPayload struct {
	Configured bool     `json:"configured"`
	Connected  bool     `json:"connected"`
	Interface  string   `json:"interface,omitempty"`
	IP         string   `json:"ip,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	Error      string   `json:"error,omitempty"`
}

type workerHealthPayload struct {
	Status    string            `json:"status"`
	Workspace string            `json:"workspace"`
	VPN       *workerVPNPayload `json:"vpn,omitempty"`
}

func runDoctor(cfg *config.Config, args []string) (string, error) {
	defaultTimeout := time.Duration(cfg.Sandbox.TimeoutSeconds) * time.Second
	if defaultTimeout <= 0 {
		defaultTimeout = 5 * time.Second
	}

	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	jsonFlag := fs.Bool("json", false, "output doctor diagnostics as JSON")
	timeoutFlag := fs.Duration("timeout", defaultTimeout, "timeout for probing sandbox worker /healthz")

	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if *timeoutFlag <= 0 {
		return "", errors.New("--timeout must be greater than 0")
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected arguments for doctor: %s", strings.Join(fs.Args(), " "))
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("determine working directory: %w", err)
	}

	healthCheck, healthPayload := checkWorkerHealthz(cfg.Sandbox.WorkerURL, *timeoutFlag)
	checks := []doctorCheck{
		checkDoctorConfig(cfg),
		checkWorkspaceMount(cfg, cwd),
		healthCheck,
	}
	if vpnCheck, include := checkHTBVPN(cwd, healthCheck, healthPayload); include {
		checks = append(checks, vpnCheck)
	}

	passed := 0
	for _, c := range checks {
		if c.Status == doctorStatusPass {
			passed++
		}
	}

	report := doctorReport{
		OK:     passed == len(checks),
		Passed: passed,
		Total:  len(checks),
		Checks: checks,
	}

	var rendered string
	if *jsonFlag {
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshal doctor report: %w", err)
		}
		rendered = string(raw)
	} else {
		rendered = formatDoctorReport(report)
	}

	if !report.OK {
		return rendered, fmt.Errorf("doctor checks failed (%d/%d passed)", report.Passed, report.Total)
	}
	return rendered, nil
}

func checkDoctorConfig(cfg *config.Config) doctorCheck {
	return doctorCheck{
		Name:   "config",
		Status: doctorStatusPass,
		Detail: fmt.Sprintf(
			"valid (ollama=%s, model=%s, sandbox=%s, engagement=%s, mcp_servers=%d)",
			cfg.Ollama.BaseURL,
			cfg.Ollama.DefaultModel,
			cfg.Sandbox.WorkerURL,
			cfg.Sandbox.EngagementID,
			len(cfg.MCPServers),
		),
	}
}

func checkWorkspaceMount(cfg *config.Config, baseDir string) doctorCheck {
	rawPath := cfg.ResolveSandboxWorkspacePath(baseDir)
	absPath, err := filepath.Abs(rawPath)
	if err != nil {
		return doctorCheck{
			Name:     "workspace_mount",
			Status:   doctorStatusFail,
			Detail:   fmt.Sprintf("failed to resolve absolute host mount path %q: %v", rawPath, err),
			HostPath: rawPath,
		}
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return doctorCheck{
			Name:     "workspace_mount",
			Status:   doctorStatusFail,
			Detail:   fmt.Sprintf("host workspace mount unavailable at %q: %v (create it or run docker compose up)", absPath, err),
			HostPath: absPath,
		}
	}
	if !info.IsDir() {
		return doctorCheck{
			Name:     "workspace_mount",
			Status:   doctorStatusFail,
			Detail:   fmt.Sprintf("host workspace mount %q is not a directory", absPath),
			HostPath: absPath,
		}
	}

	ws, err := security.NewWorkspace(absPath)
	if err != nil {
		return doctorCheck{
			Name:     "workspace_mount",
			Status:   doctorStatusFail,
			Detail:   fmt.Sprintf("failed to canonicalize host workspace mount %q: %v", absPath, err),
			HostPath: absPath,
		}
	}

	detail := ws.Root()
	if ws.Root() != absPath {
		detail = fmt.Sprintf("%s -> %s", absPath, ws.Root())
	}
	return doctorCheck{
		Name:     "workspace_mount",
		Status:   doctorStatusPass,
		Detail:   detail,
		HostPath: ws.Root(),
	}
}

func checkWorkerHealthz(workerURL string, timeout time.Duration) (doctorCheck, *workerHealthPayload) {
	healthURL := strings.TrimRight(strings.TrimSpace(workerURL), "/") + "/healthz"
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
	if err != nil {
		return doctorCheck{
			Name:   "worker_healthz",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("invalid worker /healthz request: %v", err),
			URL:    healthURL,
		}, nil
	}

	started := time.Now()
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	elapsedMS := time.Since(started).Milliseconds()
	if err != nil {
		return doctorCheck{
			Name:       "worker_healthz",
			Status:     doctorStatusFail,
			Detail:     fmt.Sprintf("probe failed: %v", err),
			URL:        healthURL,
			DurationMS: elapsedMS,
		}, nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return doctorCheck{
			Name:       "worker_healthz",
			Status:     doctorStatusFail,
			Detail:     fmt.Sprintf("failed to read /healthz response: %v", err),
			URL:        healthURL,
			DurationMS: elapsedMS,
		}, nil
	}

	var payload workerHealthPayload
	parseErr := json.Unmarshal(body, &payload)

	if resp.StatusCode != http.StatusOK {
		detail := fmt.Sprintf("HTTP %d from %s: %s", resp.StatusCode, healthURL, strings.TrimSpace(string(body)))
		if parseErr == nil && payload.VPN != nil && payload.VPN.Configured && !payload.VPN.Connected && payload.VPN.Error != "" {
			detail = fmt.Sprintf("HTTP %d from %s (vpn: %s)", resp.StatusCode, healthURL, payload.VPN.Error)
		}
		var parsedPtr *workerHealthPayload
		if parseErr == nil {
			parsedPtr = &payload
		}
		return doctorCheck{
			Name:            "worker_healthz",
			Status:          doctorStatusFail,
			Detail:          detail,
			URL:             healthURL,
			WorkerWorkspace: payload.Workspace,
			DurationMS:      elapsedMS,
		}, parsedPtr
	}

	if parseErr != nil {
		return doctorCheck{
			Name:       "worker_healthz",
			Status:     doctorStatusFail,
			Detail:     fmt.Sprintf("invalid JSON from /healthz: %v", parseErr),
			URL:        healthURL,
			DurationMS: elapsedMS,
		}, nil
	}
	if payload.Status != "ok" || strings.TrimSpace(payload.Workspace) == "" {
		return doctorCheck{
			Name:            "worker_healthz",
			Status:          doctorStatusFail,
			Detail:          fmt.Sprintf("unhealthy payload: status=%q workspace=%q", payload.Status, payload.Workspace),
			URL:             healthURL,
			WorkerWorkspace: payload.Workspace,
			DurationMS:      elapsedMS,
		}, &payload
	}

	return doctorCheck{
		Name:            "worker_healthz",
		Status:          doctorStatusPass,
		Detail:          fmt.Sprintf("ok (url=%s, worker_workspace=%s, latency=%dms)", healthURL, payload.Workspace, elapsedMS),
		URL:             healthURL,
		WorkerWorkspace: payload.Workspace,
		DurationMS:      elapsedMS,
	}, &payload
}

func checkHTBVPN(baseDir string, workerCheck doctorCheck, payload *workerHealthPayload) (doctorCheck, bool) {
	ovpnFiles, _ := filepath.Glob(filepath.Join(baseDir, "secrets", "*.ovpn"))
	hasLocalProfile := len(ovpnFiles) > 0
	hasRemoteVPN := payload != nil && payload.VPN != nil

	if !hasLocalProfile && !hasRemoteVPN {
		return doctorCheck{}, false
	}

	if hasRemoteVPN && payload.VPN.Configured {
		if payload.VPN.Connected {
			detail := fmt.Sprintf("connected on %s (%s)", payload.VPN.Interface, payload.VPN.IP)
			if len(payload.VPN.Routes) > 0 {
				detail += fmt.Sprintf(", routes=%s", strings.Join(payload.VPN.Routes, ", "))
			}
			return doctorCheck{
				Name:   "htb_vpn",
				Status: doctorStatusPass,
				Detail: detail,
			}, true
		}
		errMsg := strings.TrimSpace(payload.VPN.Error)
		if errMsg == "" {
			errMsg = "tunnel interface is not active"
		}
		return doctorCheck{
			Name:   "htb_vpn",
			Status: doctorStatusFail,
			Detail: fmt.Sprintf("OpenVPN configured inside sandbox, but tunnel is down: %s", errMsg),
		}, true
	}

	if hasLocalProfile && workerCheck.Status == doctorStatusPass {
		return doctorCheck{
			Name:   "htb_vpn",
			Status: doctorStatusFail,
			Detail: "OpenVPN profile found in ./secrets/, but sandbox is running without compose.htb.yaml (no container VPN tunnel); start with: docker compose -f compose.yaml -f compose.htb.yaml up -d --build sandbox (and disconnect host OpenVPN if using the same profile)",
		}, true
	}

	if hasLocalProfile && payload == nil {
		return doctorCheck{
			Name:   "htb_vpn",
			Status: doctorStatusFail,
			Detail: "OpenVPN profile found in ./secrets/, but sandbox worker /healthz is unreachable; ensure Docker is running with: docker compose -f compose.yaml -f compose.htb.yaml up -d --build sandbox",
		}, true
	}

	return doctorCheck{}, false
}

func formatDoctorReport(report doctorReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Kallisto Doctor (%d/%d passed):", report.Passed, report.Total)
	for _, c := range report.Checks {
		label := "PASS"
		if c.Status != doctorStatusPass {
			label = "FAIL"
		}
		fmt.Fprintf(&b, "\n[%s] %s: %s", label, c.Name, c.Detail)
	}
	return b.String()
}
