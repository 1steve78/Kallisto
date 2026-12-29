package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProcessDoctorPassesWhenConfigMountAndWorkerAreHealthy(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	wsDir := filepath.Join(dir, "engagements", "engagement-eng-1")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":    "ok",
			"workspace": "/workspace",
		})
	}))
	defer worker.Close()

	cfgYAML := `ollama:
  base_url: "http://localhost:11434"
  default_model: "qwen3:1.7b"
  timeout_seconds: 30
sandbox:
  worker_url: "` + worker.URL + `"
  engagement_id: "eng-1"
  timeout_seconds: 2
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := process([]string{"doctor"})
	if err != nil {
		t.Fatalf("process(doctor) error = %v\noutput:\n%s", err, out)
	}
	for _, want := range []string{
		"Kallisto Doctor (3/3 passed):",
		"[PASS] config:",
		"[PASS] workspace_mount:",
		"[PASS] worker_healthz:",
		"worker_workspace=/workspace",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q:\n%s", want, out)
		}
	}

	jsonOut, err := process([]string{"doctor", "--json"})
	if err != nil {
		t.Fatalf("process(doctor --json) error = %v", err)
	}
	var report doctorReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("invalid doctor JSON %q: %v", jsonOut, err)
	}
	if !report.OK || report.Passed != 3 || report.Total != 3 {
		t.Fatalf("unexpected doctor JSON summary: %#v", report)
	}
}

func TestProcessDoctorFailsFalsifiablyOnMissingMountOrUnhealthyWorker(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"workspace root unavailable"}`))
	}))
	defer worker.Close()

	cfgYAML := `ollama:
  base_url: "http://localhost:11434"
  default_model: "qwen3:1.7b"
  timeout_seconds: 30
sandbox:
  worker_url: "` + worker.URL + `"
  engagement_id: "missing-eng"
  timeout_seconds: 2
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := process([]string{"doctor"})
	if err == nil {
		t.Fatalf("process(doctor) expected failure, got nil:\n%s", out)
	}
	if !strings.Contains(out, "Kallisto Doctor (1/3 passed):") {
		t.Errorf("unexpected summary in:\n%s", out)
	}
	if !strings.Contains(out, "[FAIL] workspace_mount:") {
		t.Errorf("expected workspace_mount failure in:\n%s", out)
	}
	if !strings.Contains(out, "[FAIL] worker_healthz:") {
		t.Errorf("expected worker_healthz failure in:\n%s", out)
	}
}

func TestProcessDoctorHTBVPNDiagnostics(t *testing.T) {
	t.Run("passes 4/4 when sandbox reports connected VPN", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		if err := os.MkdirAll(filepath.Join(dir, "engagements", "engagement-htb"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "secrets", "htb.ovpn"), []byte("client\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":    "ok",
				"workspace": "/workspace",
				"vpn": map[string]any{
					"configured": true,
					"connected":  true,
					"interface":  "tun0",
					"ip":         "10.10.14.140/23",
					"routes":     []string{"10.129.0.0/16 via 10.10.14.1"},
				},
			})
		}))
		defer worker.Close()

		cfgYAML := "ollama:\n  base_url: \"http://localhost:11434\"\n  default_model: \"qwen3:1.7b\"\n  timeout_seconds: 30\nsandbox:\n  worker_url: \"" + worker.URL + "\"\n  engagement_id: \"htb\"\n  timeout_seconds: 2\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		out, err := process([]string{"doctor"})
		if err != nil {
			t.Fatalf("doctor failed: %v\n%s", err, out)
		}
		for _, want := range []string{"Kallisto Doctor (4/4 passed):", "[PASS] htb_vpn: connected on tun0 (10.10.14.140/23)"} {
			if !strings.Contains(out, want) {
				t.Errorf("doctor output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("fails htb_vpn when secrets profile exists but sandbox lacks VPN overlay", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		if err := os.MkdirAll(filepath.Join(dir, "engagements", "engagement-htb"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "secrets", "htb.ovpn"), []byte("client\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":    "ok",
				"workspace": "/workspace",
			})
		}))
		defer worker.Close()

		cfgYAML := "ollama:\n  base_url: \"http://localhost:11434\"\n  default_model: \"qwen3:1.7b\"\n  timeout_seconds: 30\nsandbox:\n  worker_url: \"" + worker.URL + "\"\n  engagement_id: \"htb\"\n  timeout_seconds: 2\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		out, err := process([]string{"doctor"})
		if err == nil {
			t.Fatalf("expected doctor failure when secrets/htb.ovpn exists without compose.htb.yaml:\n%s", out)
		}
		if !strings.Contains(out, "[FAIL] htb_vpn:") || !strings.Contains(out, "compose.htb.yaml") {
			t.Fatalf("expected actionable compose.htb.yaml hint:\n%s", out)
		}
	})

	t.Run("fails htb_vpn when sandbox reports disconnected VPN with 503", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)

		if err := os.MkdirAll(filepath.Join(dir, "engagements", "engagement-htb"), 0o755); err != nil {
			t.Fatal(err)
		}

		worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":    "unhealthy",
				"workspace": "/workspace",
				"vpn": map[string]any{
					"configured": true,
					"connected":  false,
					"error":      "OpenVPN daemon is not running",
				},
			})
		}))
		defer worker.Close()

		cfgYAML := "ollama:\n  base_url: \"http://localhost:11434\"\n  default_model: \"qwen3:1.7b\"\n  timeout_seconds: 30\nsandbox:\n  worker_url: \"" + worker.URL + "\"\n  engagement_id: \"htb\"\n  timeout_seconds: 2\n"
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		out, err := process([]string{"doctor"})
		if err == nil {
			t.Fatalf("expected doctor failure on 503 VPN down:\n%s", out)
		}
		if !strings.Contains(out, "[FAIL] htb_vpn:") || !strings.Contains(out, "OpenVPN daemon is not running") {
			t.Fatalf("expected VPN failure details in doctor output:\n%s", out)
		}
	})
}
