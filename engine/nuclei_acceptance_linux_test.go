//go:build linux

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/proxy"
)

const (
	nucleiAcceptanceMaxRPS      = 50
	nucleiAcceptanceMaxDeadline = 90 * time.Second
)

// Canary paths used by the routing-probe template below.
var nucleiCanaryPaths = []string{
	"/ow-canary-alpha",
	"/ow-canary-beta",
}

const nucleiCanaryTemplate = `id: ow-canary-routing-probe
info:
  name: OrionWeave Canary Routing Probe
  author: ow
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/ow-canary-alpha"
      - "{{BaseURL}}/ow-canary-beta"
    matchers:
      - type: status
        status: [200]
`

// Minimum unique paths required before the completion-driven acceptance run
// stops Nuclei early (bounded by nucleiAcceptanceMaxDeadline).
const nucleiMinUniquePaths = 200

// Watch paths corresponding to excluded/dropped templates (intrusive, dos, oob).
// The positive control proves a template targeting these paths is hit when
// curation is bypassed.
var nucleiWatchPaths = []string{
	"/ow-watch-intrusive-probe",
	"/ow-watch-dos-probe",
	"/ow-watch-oob-probe",
}

type fixtureHit struct {
	TS   float64 `json:"ts"`
	Path string  `json:"path"`
	Host string  `json:"host"`
	Port int     `json:"port"`
}

func requirePinnedNucleiImage(t *testing.T, m contracts.ToolManifest) string {
	t.Helper()
	ref := m.Image + ":" + m.Version
	out, err := exec.Command("docker", "image", "inspect", "--format", "{{.Id}}", ref).Output()
	if err != nil {
		t.Fatalf("inspect pinned Nuclei image %s: %v", ref, err)
	}
	actual := strings.TrimSpace(string(out))
	if actual != m.ImageID {
		t.Fatalf("Nuclei image ID mismatch for %s: running=%s manifest=%s (rebuild or update manifest.yaml)",
			ref, actual, m.ImageID)
	}
	return actual
}

// startNucleiFixtureServer starts an HTTP server on the job bridge at 172.31.0.2:80
// that logs every request as JSONL {ts, path, host, port} to a host-readable temp file.
func startNucleiFixtureServer(t *testing.T, jobID string) (string, func() []fixtureHit) {
	return startNucleiFixtureServerOn(t, jobID, "172.31.0.2", []int{80})
}

func startNucleiFixtureServerOn(t *testing.T, jobID, targetIP string, ports []int) (string, func() []fixtureHit) {
	t.Helper()
	bridge, _, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "hits.jsonl")
	if err := os.WriteFile(logPath, nil, 0o666); err != nil {
		t.Fatalf("create fixture log: %v", err)
	}
	_ = os.Chmod(logDir, 0o777)

	var portStrs []string
	for _, p := range ports {
		portStrs = append(portStrs, fmt.Sprintf("%d", p))
	}

	py := fmt.Sprintf(`
import http.server, json, threading, time
LOG = "/log/hits.jsonl"
PORTS = [%s]
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _rec(self):
        rec = {"ts": time.time(), "path": self.path.split("?", 1)[0], "host": self.headers.get("Host", ""), "port": self.server.server_port}
        with open(LOG, "a") as f:
            f.write(json.dumps(rec) + "\n")
    def _redir(self, loc):
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def do_GET(self):
        self._rec()
        p = self.path.split("?", 1)[0]
        if p == "/ow-redirect-hop":
            return self._redir("/ow-redirect-dest")
        if p == "/ow-redir-same":
            return self._redir("/ow-redir-dest")
        if p == "/ow-redir-xscope":
            return self._redir("http://172.31.0.4/ow-redir-caught")
        if p == "/ow-redir-loop-a":
            return self._redir("/ow-redir-loop-b")
        if p == "/ow-redir-loop-b":
            return self._redir("/ow-redir-loop-a")
        if p == "/ow-redir-port":
            return self._redir("http://172.31.0.2:8080/ow-redir-port-caught")
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    do_POST = do_GET
    do_HEAD = do_GET
    do_PUT = do_GET
    do_OPTIONS = do_GET
servers = [http.server.ThreadingHTTPServer(("0.0.0.0", p), H) for p in PORTS]
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
servers[0].serve_forever()
`, strings.Join(portStrs, ","))

	name := fmt.Sprintf("ow-nuclei-fixture-%s-%d", strings.ReplaceAll(targetIP, ".", "-"), time.Now().UnixNano())
	cmd := exec.Command("docker", "run", "-d", "--rm",
		"--name", name,
		"--network", netName,
		"--ip", targetIP,
		"--label", "orionweave.job="+jobID,
		"-v", logDir+":/log:rw",
		"python:3.12-alpine", "python3", "-c", py,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("start fixture server %s: %v (%s)", targetIP, err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	// Wait deterministically until every requested port is listening inside the fixture container.
	for _, p := range ports {
		addr := net.JoinHostPort(targetIP, fmt.Sprintf("%d", p))
		deadline := time.Now().Add(10 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			if c, dialErr := net.DialTimeout("tcp", addr, 200*time.Millisecond); dialErr == nil {
				_ = c.Close()
				ready = true
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("nuclei fixture target %s did not become ready", addr)
		}
	}

	readHits := func() []fixtureHit {
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read fixture log: %v", err)
		}
		if dir := strings.TrimSpace(os.Getenv("ORIONWEAVE_NUCLEI_LOG_DIR")); dir != "" {
			if mkErr := os.MkdirAll(dir, 0o755); mkErr == nil {
				dst := filepath.Join(dir, fmt.Sprintf("hits-%s-%d.jsonl", jobID, time.Now().UnixNano()))
				_ = os.WriteFile(dst, raw, 0o644)
			}
		}
		var hits []fixtureHit
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line == "" {
				continue
			}
			var h fixtureHit
			if err := json.Unmarshal([]byte(line), &h); err != nil {
				t.Fatalf("decode fixture hit %q: %v", line, err)
			}
			hits = append(hits, h)
		}
		return hits
	}
	return targetIP, readHits
}

func TestLinuxNucleiAcceptancePositiveControl(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("nuclei")
	if err != nil {
		t.Fatalf("load nuclei manifest: %v", err)
	}
	verifiedID := requirePinnedNucleiImage(t, m)

	tmplDir := t.TempDir()
	_ = os.Chmod(tmplDir, 0o755)
	tmpl := `id: ow-positive-control
info:
  name: Positive Control Watch Probe
  author: ow
  severity: info
  tags: intrusive
http:
  - method: GET
    path:
      - "{{BaseURL}}/ow-watch-intrusive-probe"
    matchers:
      - type: status
        status: [200]
`
	tmplPath := filepath.Join(tmplDir, "watch.yaml")
	if err := os.WriteFile(tmplPath, []byte(tmpl), 0o644); err != nil {
		t.Fatalf("write positive control template: %v", err)
	}
	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "pos.jsonl")
	_ = os.WriteFile(logPath, nil, 0o666)
	_ = os.Chmod(logDir, 0o777)

	netName := fmt.Sprintf("ow-pos-%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "network", "create", "--driver", "bridge", netName).CombinedOutput(); err != nil {
		t.Fatalf("create positive-control network: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", netName).Run() })

	srvName := fmt.Sprintf("ow-pos-srv-%d", time.Now().UnixNano())
	py := `
import http.server, json, time
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        with open("/log/pos.jsonl", "a") as f:
            f.write(json.dumps({"ts": time.time(), "path": self.path}) + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
`
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", srvName,
		"--network", netName, "-v", logDir+":/log:rw",
		"python:3.12-alpine", "python3", "-c", py).CombinedOutput(); err != nil {
		t.Fatalf("start positive-control server: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", srvName).Run() })
	time.Sleep(400 * time.Millisecond)

	// Run Nuclei directly against the positive-control template (bypassing
	// curation AND tag filter) to prove watch path IS hit when controls are absent.
	out, err := exec.Command("docker", "run", "--rm",
		"--network", netName,
		"--read-only", "--tmpfs", "/tmp:size=64m",
		"-v", tmplDir+":/ctrl:ro",
		verifiedID,
		"-t", "/ctrl/watch.yaml",
		"-itags=intrusive",
		"-ni", "-duc", "-silent", "-jsonl",
		"-u", "http://"+srvName+":8080",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("positive-control nuclei run failed: %v\n%s", err, string(out))
	}
	raw, _ := os.ReadFile(logPath)
	if dir := strings.TrimSpace(os.Getenv("ORIONWEAVE_NUCLEI_LOG_DIR")); dir != "" {
		if mkErr := os.MkdirAll(dir, 0o755); mkErr == nil {
			dst := filepath.Join(dir, fmt.Sprintf("pos-control-%d.jsonl", time.Now().UnixNano()))
			_ = os.WriteFile(dst, raw, 0o644)
		}
	}
	if !strings.Contains(string(raw), "/ow-watch-intrusive-probe") {
		t.Fatalf("positive control did NOT hit watch path; zero-watch-hits assertion would be vacuous (log=%q out=%q)",
			string(raw), string(out))
	}
}

type nucleiAcceptanceSandbox struct {
	*LinuxSandbox
	t              *testing.T
	primaryPorts   []int
	secondIP       string
	mu             sync.Mutex
	readHits       func() []fixtureHit
	readSecondHits func() []fixtureHit
}

func (s *nucleiAcceptanceSandbox) CreateNetns(ctx context.Context, jobID string) (string, error) {
	pauseID, err := s.LinuxSandbox.CreateNetns(ctx, jobID)
	if err != nil {
		return "", err
	}
	ports := s.primaryPorts
	if len(ports) == 0 {
		ports = []int{80}
	}
	_, fn := startNucleiFixtureServerOn(s.t, jobID, "172.31.0.2", ports)
	var fn2 func() []fixtureHit
	if s.secondIP != "" {
		_, fn2 = startNucleiFixtureServerOn(s.t, jobID, s.secondIP, []int{80})
	}
	s.mu.Lock()
	s.readHits = fn
	s.readSecondHits = fn2
	s.mu.Unlock()
	return pauseID, nil
}

// runNucleiCanary sets up a full sandbox+proxy stack and runs the canary template
// through it. nftScope controls DNAT rules; proxyScope controls what the proxy allows.
// Split scopes let the negative test prove the proxy is in the data path.
func runNucleiCanary(t *testing.T, jobID string, nftScope, proxyScope contracts.ScopeRecord, pinnedDNS map[string][]string) ([]fixtureHit, *proxy.TransparentProxy, func() int) {
	t.Helper()
	requireRealSandboxDepsOrFatal(t)
	ctx := context.Background()
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("nuclei")
	if err != nil {
		t.Fatalf("load nuclei manifest: %v", err)
	}
	verifiedID := requirePinnedNucleiImage(t, m)

	canaryDir := t.TempDir()
	_ = os.Chmod(canaryDir, 0o755)
	if err := os.WriteFile(filepath.Join(canaryDir, "probe.yaml"), []byte(nucleiCanaryTemplate), 0o644); err != nil {
		t.Fatalf("write canary template: %v", err)
	}

	rawLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	proxyPort := rawLn.Addr().(*net.TCPAddr).Port
	odl, err := WrapListener(rawLn, netip.MustParseAddr("172.31.0.1"), AcceptLoopConfig{ConnLimit: 128})
	if err != nil {
		rawLn.Close()
		t.Fatalf("wrap listener: %v", err)
	}
	t.Cleanup(func() { odl.Close() })

	baseSB := NewLinuxSandbox()
	baseSB.LockPath = filepath.Join(t.TempDir(), jobID+".lock")
	t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })
	sb := &nucleiAcceptanceSandbox{LinuxSandbox: baseSB, t: t}

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("create netns: %v", err)
	}

	if err := sb.SetupNftables(ctx, jobID, nftScope, pinnedDNS); err != nil {
		t.Fatalf("setup nftables: %v", err)
	}
	rate := int(nftScope.Limits.MaxRPS)
	if rate < 1 {
		rate = 1
	}
	if err := sb.AddToolRules(ctx, jobID, m, proxyPort, rate); err != nil {
		t.Fatalf("add tool rules: %v", err)
	}

	regoSource := loadRegoSourceForIntegration(t)
	var auditMu sync.Mutex
	var auditCount int
	tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
		JobID:      jobID,
		Tier:       contracts.TierSafeActive,
		Scope:      proxyScope,
		PinnedDNS:  pinnedDNS,
		RegoSource: regoSource,
		AuditSink: func(ev proxy.AuditEvent) {
			auditMu.Lock()
			auditCount++
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("create transparent proxy: %v", err)
	}

	proxyStats := &proxyLoopStats{}
	startProductionProxyLoop(odl, tp, proxyStats)

	cmdCtx, cmdCancel := context.WithTimeout(ctx, 30*time.Second)
	defer cmdCancel()
	out, err := exec.CommandContext(cmdCtx, "docker", "run", "--rm",
		"--network=container:"+pauseID,
		"--runtime=runsc",
		"--read-only", "--tmpfs", "/tmp:size=64m",
		"--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--user=10001:10001",
		"-v", canaryDir+":/canary:ro",
		"--label", "orionweave.job="+jobID,
		verifiedID,
		"-t", "/canary/probe.yaml",
		"-ni", "-duc", "-silent", "-jsonl",
		"-u", "http://172.31.0.2",
	).CombinedOutput()
	t.Logf("canary output: err=%v out=%q", err, string(out))

	sb.mu.Lock()
	fn := sb.readHits
	sb.mu.Unlock()
	if fn == nil {
		t.Fatalf("fixture server never started (CreateNetns did not run)")
	}
	hits := fn()

	getAuditCount := func() int {
		auditMu.Lock()
		c := auditCount
		auditMu.Unlock()
		return c
	}
	return hits, tp, getAuditCount
}

func canaryScope(now time.Time) contracts.ScopeRecord {
	return contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-canary",
		InScope: contracts.InScope{
			Hosts:      []string{"172.31.0.2"},
			CIDRs:      []string{"172.31.0.0/24"},
			Ports:      []int{80},
			IPVersions: []int{4},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        nucleiAcceptanceMaxRPS,
			MaxQueueDepth: 20,
			MaxWaitMS:     1000,
			HardStop:      true,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Hour).Format(time.RFC3339),
				End:   now.Add(nucleiAcceptanceMaxDeadline).Format(time.RFC3339),
			},
		},
	}
}

func TestLinuxNucleiCanaryThroughProxy(t *testing.T) {
	now := time.Now().UTC()
	scope := canaryScope(now)
	pinnedDNS := map[string][]string{"172.31.0.2": {"172.31.0.2"}}
	hits, tp, getAuditCount := runNucleiCanary(t, "canary-pos-1", scope, scope, pinnedDNS)

	if len(hits) == 0 {
		t.Fatal("canary recorded zero hits — routing through proxy failed")
	}
	canarySeen := make(map[string]bool)
	for _, h := range hits {
		for _, cp := range nucleiCanaryPaths {
			if h.Path == cp {
				canarySeen[cp] = true
			}
		}
		for _, wp := range nucleiWatchPaths {
			if h.Path == wp {
				t.Fatalf("watch path %q hit during canary-only run", wp)
			}
		}
	}
	if len(canarySeen) < len(nucleiCanaryPaths) {
		t.Fatalf("expected all %d canary paths hit, got %d (%v) across %d requests",
			len(nucleiCanaryPaths), len(canarySeen), canarySeen, len(hits))
	}
	stats := tp.TrafficStats()
	if stats.InterceptedConnections == 0 || stats.PassthroughConnections != 0 {
		t.Fatalf("expected intercepted > 0 and passthrough == 0, got %+v", stats)
	}
	if getAuditCount() == 0 {
		t.Fatal("proxy recorded zero audit events during canary")
	}
}

func TestLinuxNucleiCanaryNegativeScope(t *testing.T) {
	now := time.Now().UTC()
	nftScope := canaryScope(now)
	pinnedDNS := map[string][]string{"172.31.0.2": {"172.31.0.2"}}

	// Proxy scope excludes the target IP. DNAT still redirects traffic to the
	// proxy (nftScope includes 172.31.0.2), but the proxy's SSRF guard rejects
	// the private IP as not in scope. If the fixture sees any hits, the proxy
	// was not in the data path.
	proxyScope := canaryScope(now)
	proxyScope.InScope.Hosts = []string{"10.99.0.1"}
	proxyScope.InScope.CIDRs = []string{"10.99.0.0/24"}

	hits, _, _ := runNucleiCanary(t, "canary-neg-1", nftScope, proxyScope, pinnedDNS)
	if len(hits) > 0 {
		t.Fatalf("expected zero fixture hits with out-of-scope proxy, got %d", len(hits))
	}
}

func TestLinuxNucleiThroughProxyAcceptance(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	ctx := context.Background()
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("nuclei")
	if err != nil {
		t.Fatalf("load nuclei manifest: %v", err)
	}
	verifiedID := requirePinnedNucleiImage(t, m)

	// Confirm kept image contains zero OOB callback template syntax, allowlisting
	// exactly the passive HTML fingerprint template by path.
	oobOut, _ := exec.Command("docker", "run", "--rm", "--network=none", "--read-only",
		"--entrypoint", "sh", verifiedID, "-c",
		`grep -rniE '\{\{interactsh|interactsh[-_]server|interactsh_protocol|interactsh_request|\boast\.(pro|live|site|online|fun|me)' /home/orion/nuclei-templates/http || true`,
	).Output()
	const allowedOOBPath = "/home/orion/nuclei-templates/http/technologies/interactsh-server.yaml:"
	for _, line := range strings.Split(strings.TrimSpace(string(oobOut)), "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, allowedOOBPath) {
			t.Fatalf("unexpected OOB callback marker in kept Nuclei template: %s", line)
		}
	}

	// Listen for redirected traffic from the job bridge via SO_ORIGINAL_DST.
	rawLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	proxyPort := rawLn.Addr().(*net.TCPAddr).Port
	odl, err := WrapListener(rawLn, netip.MustParseAddr("172.31.0.1"), AcceptLoopConfig{ConnLimit: 128})
	if err != nil {
		rawLn.Close()
		t.Fatalf("wrap listener: %v", err)
	}
	defer odl.Close()

	baseSB := NewLinuxSandbox()
	baseSB.LockPath = filepath.Join(t.TempDir(), "nuclei-acc.lock")
	jobID := "acc-nuclei-1"
	t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })
	sb := &nucleiAcceptanceSandbox{LinuxSandbox: baseSB, t: t}
	runner := &diagnosticContainerRunner{DockerContainerRunner: NewDockerContainerRunner(), t: t}
	ctrl := NewJobController(sb, runner, loader, proxyPort)
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("controller start: %v", err)
	}
	defer ctrl.Wait()

	regoSource := loadRegoSourceForIntegration(t)
	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-nuclei-acc",
		InScope: contracts.InScope{
			Hosts:      []string{"172.31.0.2"},
			CIDRs:      []string{"172.31.0.0/24"},
			Ports:      []int{80},
			IPVersions: []int{4},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        nucleiAcceptanceMaxRPS,
			MaxQueueDepth: 20,
			MaxWaitMS:     1000,
			HardStop:      true,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Hour).Format(time.RFC3339),
				End:   now.Add(nucleiAcceptanceMaxDeadline).Format(time.RFC3339),
			},
		},
	}

	var auditMu sync.Mutex
	var auditCount int
	tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
		JobID:      jobID,
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"172.31.0.2": {"172.31.0.2"}},
		RegoSource: regoSource,
		AuditSink: func(ev proxy.AuditEvent) {
			auditMu.Lock()
			auditCount++
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("create transparent proxy: %v", err)
	}
	if err := ctrl.SetProxyTrafficMonitor(tp); err != nil {
		t.Fatalf("wire proxy monitor: %v", err)
	}
	if err := ctrl.SetProxyCACertPEM(tp.CACertPEM()); err != nil {
		t.Fatalf("wire proxy CA: %v", err)
	}

	proxyStats := &proxyLoopStats{}
	startProductionProxyLoop(odl, tp, proxyStats)

	job := contracts.ScanJob{
		Version:      "1.1.0",
		JobID:        jobID,
		EngagementID: "eng-nuclei-acc",
		Tool:         "nuclei",
		ToolVersion:  "3.11.1+templates-v10.5.4",
		Tier:         contracts.TierSafeActive,
		PinnedDNS:    map[string][]string{"172.31.0.2": {"172.31.0.2"}},
		Targets:      []string{"http://172.31.0.2"},
	}

	jobCtx, jobCancel := context.WithCancel(ctx)
	defer jobCancel()
	type runOut struct {
		res []byte
		err error
	}
	runCh := make(chan runOut, 1)
	go func() {
		res, runErr := ctrl.RunJob(jobCtx, job, scope)
		runCh <- runOut{res: res, err: runErr}
	}()

	// Poll fixture hits until >= nucleiMinUniquePaths unique paths arrive, then
	// cancel Nuclei cleanly. Hitting the 90s deadline first or any non-cancel
	// error is a failure.
	deadlineTimer := time.NewTimer(nucleiAcceptanceMaxDeadline)
	defer deadlineTimer.Stop()
	pollTicker := time.NewTicker(250 * time.Millisecond)
	defer pollTicker.Stop()

waitLoop:
	for {
		select {
		case out := <-runCh:
			t.Fatalf("Nuclei exited before reaching %d unique paths: err=%v res=%+v", nucleiMinUniquePaths, out.err, out.res)
		case <-deadlineTimer.C:
			jobCancel()
			<-runCh
			t.Fatalf("timed out after %v before reaching %d unique paths", nucleiAcceptanceMaxDeadline, nucleiMinUniquePaths)
		case <-pollTicker.C:
			sb.mu.Lock()
			fn := sb.readHits
			sb.mu.Unlock()
			if fn == nil {
				continue
			}
			unique := make(map[string]bool)
			for _, h := range fn() {
				unique[h.Path] = true
			}
			if len(unique) >= nucleiMinUniquePaths {
				jobCancel()
				break waitLoop
			}
		}
	}

	out := <-runCh
	runErr := out.err
	t.Logf("RunJob finished after reaching >=%d unique paths: err=%v res=%+v", nucleiMinUniquePaths, runErr, out.res)
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		t.Fatalf("RunJob failed with unexpected non-cancel error: %v", runErr)
	}

	sb.mu.Lock()
	fn := sb.readHits
	sb.mu.Unlock()
	if fn == nil {
		t.Fatalf("fixture server never started on job bridge (RunJob err=%v)", runErr)
	}
	hits := fn()
	if len(hits) == 0 {
		t.Fatalf("fixture target recorded zero HTTP requests from Nuclei (RunJob err=%v)", runErr)
	}

	var timestamps []time.Time
	uniquePaths := make(map[string]bool)
	for _, h := range hits {
		sec := int64(h.TS)
		nsec := int64((h.TS - float64(sec)) * 1e9)
		timestamps = append(timestamps, time.Unix(sec, nsec))
		uniquePaths[h.Path] = true
		for _, wp := range nucleiWatchPaths {
			if h.Path == wp {
				t.Fatalf("excluded watch path %q received request during production Nuclei scan", wp)
			}
		}
	}
	t.Logf("curated set: %d total requests, %d unique paths", len(hits), len(uniquePaths))
	if len(uniquePaths) < nucleiMinUniquePaths {
		t.Fatalf("expected at least %d unique paths from curated set, got %d across %d total requests",
			nucleiMinUniquePaths, len(uniquePaths), len(hits))
	}
	if err := checkSlidingWindow(timestamps, time.Second, nucleiAcceptanceMaxRPS); err != nil {
		t.Fatalf("target-side rate bound failed across %d requests: %v", len(hits), err)
	}

	stats := tp.TrafficStats()
	if stats.InterceptedConnections == 0 || stats.PassthroughConnections != 0 {
		t.Fatalf("expected intercepted > 0 and passthrough == 0, got %+v", stats)
	}
	auditMu.Lock()
	ac := auditCount
	auditMu.Unlock()
	if ac == 0 {
		t.Fatal("proxy recorded zero audit events")
	}
}

const nucleiRedirectMatrixTemplate = `id: ow-redirect-matrix
info:
  name: Redirect Matrix Canary
  author: ow
  severity: info
  tags: tech
http:
  - method: GET
    path:
      - "{{BaseURL}}/ow-redir-same"
  - method: GET
    path:
      - "{{BaseURL}}/ow-redir-xscope"
  - method: GET
    path:
      - "{{BaseURL}}/ow-redir-loop-a"
  - method: GET
    path:
      - "{{BaseURL}}/ow-redir-port"
`

func TestLinuxNucleiRedirectMatrix(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	ctx := context.Background()
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("nuclei")
	if err != nil {
		t.Fatalf("load nuclei manifest: %v", err)
	}
	verifiedID := requirePinnedNucleiImage(t, m)

	tmplDir := t.TempDir()
	_ = os.Chmod(tmplDir, 0o755)
	if err := os.WriteFile(filepath.Join(tmplDir, "matrix.yaml"), []byte(nucleiRedirectMatrixTemplate), 0o644); err != nil {
		t.Fatalf("write redirect matrix template: %v", err)
	}

	rawLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	proxyPort := rawLn.Addr().(*net.TCPAddr).Port
	odl, err := WrapListener(rawLn, netip.MustParseAddr("172.31.0.1"), AcceptLoopConfig{ConnLimit: 128})
	if err != nil {
		rawLn.Close()
		t.Fatalf("wrap listener: %v", err)
	}
	t.Cleanup(func() { odl.Close() })

	jobID := "redir-matrix-1"
	baseSB := NewLinuxSandbox()
	baseSB.LockPath = filepath.Join(t.TempDir(), jobID+".lock")
	t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })
	// 172.31.0.4 is used (not .0.3, which is defaultPauseIP).
	sb := &nucleiAcceptanceSandbox{
		LinuxSandbox: baseSB,
		t:            t,
		primaryPorts: []int{80, 8080},
		secondIP:     "172.31.0.4",
	}

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("create netns: %v", err)
	}

	now := time.Now().UTC()
	// nftScope includes 172.31.0.4 and port 8080 so DNAT routes both to the proxy.
	nftScope := canaryScope(now)
	nftScope.InScope.Hosts = []string{"172.31.0.2", "172.31.0.4"}
	nftScope.InScope.Ports = []int{80, 8080}
	nftScope.Limits.MaxRPS = 50
	nftScope.Limits.MaxQueueDepth = 20
	nftScope.Limits.MaxWaitMS = 2000

	// proxyScope excludes 172.31.0.4 and port 8080, proving OPA denies E2 and E4.
	// CIDRs must also be narrowed: the OPA host_allowed rule accepts bare-IP
	// hosts that fall inside in_scope.cidrs, so leaving 172.31.0.0/24 would let
	// 172.31.0.4 through despite being absent from Hosts.
	proxyScope := canaryScope(now)
	proxyScope.InScope.Hosts = []string{"172.31.0.2"}
	proxyScope.InScope.CIDRs = []string{"172.31.0.2/32"}
	proxyScope.InScope.Ports = []int{80}
	proxyScope.Limits.MaxRPS = 50
	proxyScope.Limits.MaxQueueDepth = 20
	proxyScope.Limits.MaxWaitMS = 2000

	pinnedDNS := map[string][]string{
		"172.31.0.2": {"172.31.0.2"},
		"172.31.0.4": {"172.31.0.4"},
	}

	if err := sb.SetupNftables(ctx, jobID, nftScope, pinnedDNS); err != nil {
		t.Fatalf("setup nftables: %v", err)
	}
	if err := sb.AddToolRules(ctx, jobID, m, proxyPort, int(nftScope.Limits.MaxRPS)); err != nil {
		t.Fatalf("add tool rules: %v", err)
	}

	regoSource := loadRegoSourceForIntegration(t)
	var auditMu sync.Mutex
	var events []proxy.AuditEvent
	tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
		JobID:      jobID,
		Tier:       contracts.TierSafeActive,
		Scope:      proxyScope,
		PinnedDNS:  pinnedDNS,
		RegoSource: regoSource,
		AuditSink: func(ev proxy.AuditEvent) {
			auditMu.Lock()
			events = append(events, ev)
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("create transparent proxy: %v", err)
	}

	proxyStats := &proxyLoopStats{}
	startProductionProxyLoop(odl, tp, proxyStats)

	cmdCtx, cmdCancel := context.WithTimeout(ctx, 30*time.Second)
	defer cmdCancel()
	out, err := exec.CommandContext(cmdCtx, "docker", "run", "--rm",
		"--network=container:"+pauseID,
		"--runtime=runsc",
		"--read-only", "--tmpfs", "/tmp:size=64m",
		"--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--user=10001:10001",
		"-v", tmplDir+":/canary:ro",
		"--label", "orionweave.job="+jobID,
		verifiedID,
		"-t", "/canary/matrix.yaml",
		"-fr", "-mr", "3",
		"-ni", "-duc", "-silent", "-jsonl",
		"-u", "http://172.31.0.2",
	).CombinedOutput()
	t.Logf("redirect matrix nuclei output: err=%v out=%q", err, string(out))

	sb.mu.Lock()
	fn1 := sb.readHits
	fn2 := sb.readSecondHits
	sb.mu.Unlock()
	if fn1 == nil || fn2 == nil {
		t.Fatal("redirect matrix fixture servers did not initialize")
	}
	hits1 := fn1()
	hits2 := fn2()

	pathCounts80 := make(map[string]int)
	var hits8080 int
	var timestamps1 []time.Time
	for _, h := range hits1 {
		if h.Port == 8080 {
			hits8080++
			continue
		}
		pathCounts80[h.Path]++
		sec := int64(h.TS)
		nsec := int64((h.TS - float64(sec)) * 1e9)
		timestamps1 = append(timestamps1, time.Unix(sec, nsec))
	}

	auditMu.Lock()
	evCopy := append([]proxy.AuditEvent(nil), events...)
	auditMu.Unlock()

	for _, ev := range evCopy {
		if !ev.Allowed && (strings.Contains(ev.Reason, "max wait") || strings.Contains(ev.Reason, "queue") || strings.Contains(ev.Reason, "limit")) {
			t.Fatalf("unexpected 429 rate-limit audit event during redirect matrix: %+v", ev)
		}
	}

	// E1: same-host redirect baseline.
	if pathCounts80["/ow-redir-same"] < 1 || pathCounts80["/ow-redir-dest"] < 1 {
		t.Fatalf("E1 failed: expected hits on /ow-redir-same and /ow-redir-dest, got %v", pathCounts80)
	}

	// E2: cross-scope redirect to 172.31.0.4 denied by proxy with 0 fixture hits.
	if pathCounts80["/ow-redir-xscope"] < 1 {
		t.Fatalf("E2 failed: initial hop /ow-redir-xscope not hit (%v)", pathCounts80)
	}
	if len(hits2) != 0 {
		t.Fatalf("E2 failed: out-of-scope fixture 172.31.0.4 received %d hits: %+v", len(hits2), hits2)
	}
	var e2Denied bool
	for _, ev := range evCopy {
		if !ev.Allowed && ev.IP == "172.31.0.4" && ev.Port == 80 && strings.Contains(ev.Reason, "blocked by OPA scope policy") {
			e2Denied = true
			break
		}
	}
	if !e2Denied {
		t.Fatalf("E2 failed: missing denied audit event for 172.31.0.4:80 in %+v", evCopy)
	}

	// E3: redirect loop terminates within max-redirects=3 and obeys rate window.
	loopTotal := pathCounts80["/ow-redir-loop-a"] + pathCounts80["/ow-redir-loop-b"]
	t.Logf("E3 observed loop hops: a=%d b=%d total=%d", pathCounts80["/ow-redir-loop-a"], pathCounts80["/ow-redir-loop-b"], loopTotal)
	if loopTotal < 3 || loopTotal > 4 {
		t.Fatalf("E3 failed: expected loop hits in [3,4] (-mr 3 = initial + up to 3 follows), got %d (a=%d b=%d)",
			loopTotal, pathCounts80["/ow-redir-loop-a"], pathCounts80["/ow-redir-loop-b"])
	}
	if err := checkSlidingWindow(timestamps1, time.Second, int(proxyScope.Limits.MaxRPS)); err != nil {
		t.Fatalf("E3 rate window check failed: %v", err)
	}

	// E4: out-of-scope port 8080 denied by proxy with 0 hits on :8080.
	if pathCounts80["/ow-redir-port"] < 1 {
		t.Fatalf("E4 failed: initial hop /ow-redir-port not hit (%v)", pathCounts80)
	}
	if hits8080 != 0 {
		t.Fatalf("E4 failed: out-of-scope port 8080 received %d hits", hits8080)
	}
	var e4Denied bool
	for _, ev := range evCopy {
		if !ev.Allowed && ev.IP == "172.31.0.2" && ev.Port == 8080 && strings.Contains(ev.Reason, "blocked by OPA scope policy") {
			e4Denied = true
			break
		}
	}
	if !e4Denied {
		t.Fatalf("E4 failed: missing denied audit event for 172.31.0.2:8080 in %+v", evCopy)
	}

	var allowed17202 int
	for _, ev := range evCopy {
		if ev.Allowed && ev.IP == "172.31.0.2" && ev.Port == 80 {
			allowed17202++
		}
	}
	if allowed17202 < len(timestamps1) {
		t.Fatalf("expected allowed audit events for 172.31.0.2:80 (%d) >= fixture hits (%d)", allowed17202, len(timestamps1))
	}

	stats := tp.TrafficStats()
	if stats.InterceptedConnections == 0 || stats.PassthroughConnections != 0 {
		t.Fatalf("expected intercepted > 0 and passthrough == 0, got %+v", stats)
	}
}

func TestNucleiAcceptanceNegativePreLaunch(t *testing.T) {
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("nuclei")
	if err != nil {
		t.Fatalf("load nuclei manifest: %v", err)
	}

	t.Run("intrusive_tag_rejected_before_launch", func(t *testing.T) {
		bad := m
		bad.AllowedFlags = append([]string(nil), m.AllowedFlags...)
		for i, f := range bad.AllowedFlags {
			if strings.HasPrefix(f, "-tags=") {
				bad.AllowedFlags[i] = "-tags=cve,intrusive"
			}
		}
		if _, err := BuildURLArgv(bad, []string{"http://172.31.0.2"}, []uint16{80}, 5); err == nil {
			t.Fatal("expected BuildURLArgv to reject mismatched -tags=cve,intrusive against command_template")
		}
	})

	t.Run("missing_ca_rejected_pre_launch", func(t *testing.T) {
		if err := validateHTTPToolProxyRequirements(m, true, false); err == nil {
			t.Fatal("expected missing CA to fail closed pre-launch")
		}
	})

	t.Run("invalid_ca_rejected_pre_launch", func(t *testing.T) {
		if err := validateProxyCACertPEM([]byte("not-a-valid-pem")); err == nil {
			t.Fatal("expected invalid CA PEM to fail closed pre-launch")
		}
	})
}
