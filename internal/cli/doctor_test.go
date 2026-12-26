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

	wsDir := filepath.Join(dir, "engagements", "eng-1", "workspace")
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
		"MCP Hub Doctor (3/3 passed):",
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
	if !strings.Contains(out, "MCP Hub Doctor (1/3 passed):") {
		t.Errorf("unexpected summary in:\n%s", out)
	}
	if !strings.Contains(out, "[FAIL] workspace_mount:") {
		t.Errorf("expected workspace_mount failure in:\n%s", out)
	}
	if !strings.Contains(out, "[FAIL] worker_healthz:") {
		t.Errorf("expected worker_healthz failure in:\n%s", out)
	}
}
