//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/engine"
)

type cliFixtureSandbox struct {
	*engine.LinuxSandbox
	t       *testing.T
	logPath string
}

func (s *cliFixtureSandbox) SetupNftables(ctx context.Context, jobID string, scope contracts.ScopeRecord, pinnedDNS map[string][]string) error {
	if err := s.LinuxSandbox.SetupNftables(ctx, jobID, scope, pinnedDNS); err != nil {
		return err
	}
	bridge, _, _, err := engine.JobNetworkIDs(jobID)
	if err != nil {
		return err
	}
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	logDir := filepath.Dir(s.logPath)
	py := `
import http.server, json, socketserver, time
LOG = "/log/hits.jsonl"
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        with open(LOG, "a") as f:
            f.write(json.dumps({"ts": time.time(), "path": self.path}) + "\n")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("0.0.0.0", 80), H) as srv:
    srv.serve_forever()
`
	name := fmt.Sprintf("ow-cli-fix-%s-%d", jobID, time.Now().UnixNano())
	cmd := exec.Command("docker", "run", "-d", "--rm",
		"--name", name,
		"--network", netName,
		"--ip", "172.31.0.2",
		"--label", "orionweave.job="+jobID,
		"-v", logDir+":/log:rw",
		"python:3.12-alpine", "python3", "-c", py,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("start cli fixture: %w\n%s", err, string(out))
	}
	s.t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", "172.31.0.2:80", 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("cli fixture 172.31.0.2:80 did not become ready")
}

func TestLinuxCLIScanRunnerRealSandbox(t *testing.T) {
	if os.Getenv("ORIONWEAVE_REQUIRE_SANDBOX") != "1" || os.Geteuid() != 0 {
		t.Skip("requires root and ORIONWEAVE_REQUIRE_SANDBOX=1")
	}

	logDir := t.TempDir()
	_ = os.Chmod(logDir, 0o777)
	logPath := filepath.Join(logDir, "hits.jsonl")
	if err := os.WriteFile(logPath, nil, 0o666); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	// MaxRPS = 0.05 -> 20s per token refill (burst=1), MaxWaitMS = 30000 (30s).
	// Job 1 consumes burst at t~2s; with SharedTargetLimiter, Job 2 must wait until t~20s (gap >= 15s).
	// Without SharedTargetLimiter, Job 2 gets a fresh burst and hits in ~2-4s (fails gap >= 15s).
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-cli-e2e",
		InScope: contracts.InScope{
			Hosts:          []string{"172.31.0.2"},
			CIDRs:          []string{"172.31.0.2/32"},
			Ports:          []int{80},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope:   contracts.OutOfScope{Hosts: []string{}, Paths: []string{}, DangerousURLs: []string{}, MethodsBlocked: []string{}},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        0.05,
			MaxQueueDepth: 16,
			MaxWaitMS:     30000,
			HardStop:      true,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Minute).Format(time.RFC3339),
				End:   now.Add(10 * time.Minute).Format(time.RFC3339),
			},
		},
	}

	tmpDir := t.TempDir()
	scopePath := filepath.Join(tmpDir, "scope.json")
	jobsPath := filepath.Join(tmpDir, "jobs.json")
	writeJSONFile(t, scopePath, scope)
	jobs := []contracts.ScanJob{
		{Version: "1.0.0", JobID: "clie2e-1", EngagementID: "eng-cli-e2e", Tool: "httpx", Tier: contracts.TierSafeActive, ScopeSHA256: strings.Repeat("0", 64), PinnedDNS: map[string][]string{"172.31.0.2": {"172.31.0.2"}}, Targets: []string{"http://172.31.0.2"}},
		{Version: "1.0.0", JobID: "clie2e-2", EngagementID: "eng-cli-e2e", Tool: "httpx", Tier: contracts.TierSafeActive, ScopeSHA256: strings.Repeat("0", 64), PinnedDNS: map[string][]string{"172.31.0.2": {"172.31.0.2"}}, Targets: []string{"http://172.31.0.2"}},
	}
	writeJSONFile(t, jobsPath, jobs)

	baseSB := engine.NewLinuxSandbox()
	baseSB.LockPath = filepath.Join(t.TempDir(), "cli-e2e.lock")
	sb := &cliFixtureSandbox{LinuxSandbox: baseSB, t: t, logPath: logPath}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	start := time.Now()
	args := []string{
		"--scope", scopePath,
		"--jobs", jobsPath,
		"--policy", filepath.Clean("../../policy/scope.rego"),
		"--tools-dir", filepath.Clean("../../tools"),
	}
	if err := runCLI(ctx, args, cliDeps{sandbox: sb, runner: engine.NewDockerContainerRunner()}); err != nil {
		t.Fatalf("runCLI E2E failed: %v", err)
	}
	totalElapsed := time.Since(start)

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	type hit struct {
		TS float64 `json:"ts"`
	}
	var hits []hit
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var h hit
		if err := json.Unmarshal([]byte(line), &h); err == nil {
			hits = append(hits, h)
		}
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 fixture hits across 2 CLI jobs, got %d (%s)", len(hits), string(raw))
	}
	gap := time.Duration((hits[1].TS - hits[0].TS) * float64(time.Second))
	t.Logf("CLI E2E timing: total=%v cross_job_gap=%v", totalElapsed, gap)
	if gap < 19*time.Second {
		t.Fatalf("expected cross-job gap >= 19s with SharedTargetLimiter at MaxRPS=0.05 (20s), got %v", gap)
	}
}
