//go:build linux

package engine

import (
	"bytes"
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

type zapFixtureHit struct {
	TS     float64 `json:"ts"`
	Method string  `json:"method"`
	Path   string  `json:"path"`
	Port   int     `json:"port"`
}

func requirePinnedZAPImage(t *testing.T, m contracts.ToolManifest) string {
	t.Helper()
	ref := m.Image + ":" + m.Version
	out, err := exec.Command("docker", "image", "inspect", "--format", "{{.Id}}", ref).Output()
	if err != nil {
		t.Fatalf("inspect pinned ZAP image %s: %v", ref, err)
	}
	actual := strings.TrimSpace(string(out))
	if actual != m.ImageID {
		t.Fatalf("ZAP image ID mismatch for %s: running=%s manifest=%s (rebuild or update manifest.yaml)",
			ref, actual, m.ImageID)
	}
	return actual
}

// startZAPFixtureServer starts an HTTP (or HTTPS when tlsCertDir != "") server
// on the job bridge at 172.31.0.2. It omits X-Content-Type-Options so ZAP's
// passive scanner reliably reports alert 10021, and logs every request method.
func startZAPFixtureServer(t *testing.T, jobID string, port int, tlsCertDir string) (string, func() []zapFixtureHit) {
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

	tlsSetup := ""
	if tlsCertDir != "" {
		tlsSetup = `
import ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/certs/srv.crt", "/certs/srv.key")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
`
	}

	py := fmt.Sprintf(`
import http.server, json, time
LOG = "/log/hits.jsonl"
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _rec(self):
        rec = {"ts": time.time(), "method": self.command, "path": self.path.split("?", 1)[0], "port": self.server.server_port}
        with open(LOG, "a") as f:
            f.write(json.dumps(rec) + "\n")
    def do_GET(self):
        self._rec()
        body = b"<html><body><h1>ZAP Passive Fixture</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
    do_HEAD = do_GET
    do_OPTIONS = do_GET
    do_POST = do_GET
    do_PUT = do_GET
    do_DELETE = do_GET
    do_PATCH = do_GET
srv = http.server.ThreadingHTTPServer(("0.0.0.0", %d), H)
%s
srv.serve_forever()
`, port, tlsSetup)

	name := fmt.Sprintf("ow-zap-fixture-%d", time.Now().UnixNano())
	args := []string{
		"run", "-d", "--rm",
		"--name", name,
		"--network", netName,
		"--ip", "172.31.0.2",
		"--label", "orionweave.job=" + jobID,
		"-v", logDir + ":/log:rw",
	}
	if tlsCertDir != "" {
		args = append(args, "-v", tlsCertDir+":/certs:ro")
	}
	args = append(args, "python:3.12-alpine", "python3", "-c", py)

	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("start ZAP fixture: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})
	addr := net.JoinHostPort("172.31.0.2", fmt.Sprintf("%d", port))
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
		t.Fatalf("ZAP fixture %s did not become ready within 10s", addr)
	}

	readHits := func() []zapFixtureHit {
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read fixture log: %v", err)
		}
		var hits []zapFixtureHit
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line == "" {
				continue
			}
			var h zapFixtureHit
			if err := json.Unmarshal([]byte(line), &h); err != nil {
				t.Fatalf("decode fixture hit %q: %v", line, err)
			}
			hits = append(hits, h)
		}
		return hits
	}
	return name, readHits
}

type zapAcceptanceSandbox struct {
	*LinuxSandbox
	t          *testing.T
	port       int
	tlsCertDir string
	readHits   func() []zapFixtureHit
}

func (s *zapAcceptanceSandbox) SetupNftables(ctx context.Context, jobID string, scope contracts.ScopeRecord, pinnedDNS map[string][]string) error {
	if err := s.LinuxSandbox.SetupNftables(ctx, jobID, scope, pinnedDNS); err != nil {
		return err
	}
	_, readHits := startZAPFixtureServer(s.t, jobID, s.port, s.tlsCertDir)
	s.readHits = readHits
	return nil
}

type zapParsedObs struct {
	Category string                 `json:"category"`
	Target   string                 `json:"target"`
	Title    string                 `json:"title"`
	Metadata map[string]interface{} `json:"metadata"`
}

func parseZAPWithAdapter(t *testing.T, reportBytes []byte, job contracts.ScanJob) []zapParsedObs {
	t.Helper()
	tmpDir := t.TempDir()
	reportPath := filepath.Join(tmpDir, "report.json")
	if err := os.WriteFile(reportPath, reportBytes, 0o600); err != nil {
		t.Fatalf("write temp zap report: %v", err)
	}
	jobJSON, err := json.Marshal(job)
	if err != nil {
		t.Fatalf("marshal job: %v", err)
	}
	py := `
import json, pathlib, sys
sys.path.insert(0, "contracts/python")
sys.path.insert(0, "adapters")
from orionweave_contracts import ScanJob
from zap_adapter import parse
job = ScanJob.model_validate_json(sys.argv[2])
res = parse(pathlib.Path(sys.argv[1]), job)
print(json.dumps([o.model_dump(mode="json") for o in res.observations]))
`
	pyBin := os.Getenv("ORIONWEAVE_PYTHON")
	if pyBin == "" {
		pyBin = "python3"
	}
	cmd := exec.Command(pyBin, "-c", py, reportPath, string(jobJSON))
	cmd.Dir = ".."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("zap_adapter.parse failed: %v\n%s", err, string(out))
	}
	var obs []zapParsedObs
	if err := json.Unmarshal(out, &obs); err != nil {
		t.Fatalf("decode zap_adapter output: %v\n%s", err, string(out))
	}
	return obs
}

func assertZAPPassiveOnlyAndAlert10021(t *testing.T, hits []zapFixtureHit, obs []zapParsedObs) {
	t.Helper()
	if len(hits) == 0 {
		t.Fatal("fixture recorded zero requests from ZAP")
	}
	for _, h := range hits {
		switch h.Method {
		case "GET", "HEAD", "OPTIONS":
		default:
			t.Fatalf("ZAP sent non-passive HTTP method %q to %s", h.Method, h.Path)
		}
	}
	found10021 := false
	for _, o := range obs {
		pid, _ := o.Metadata["plugin_id"].(string)
		if pid == "10021" || strings.Contains(o.Title, "X-Content-Type-Options") {
			found10021 = true
			break
		}
	}
	if !found10021 {
		t.Fatalf("expected planted passive alert 10021 (X-Content-Type-Options) in %d parsed observations, got %+v", len(obs), obs)
	}
}

func runZAPAcceptance(t *testing.T, jobID string, port int, targetURL string, tlsCertDir string) {
	t.Helper()
	requireRealSandboxDepsOrFatal(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	loader := NewManifestLoader("../tools")
	m, err := loader.Load("zap")
	if err != nil {
		t.Fatalf("load zap manifest: %v", err)
	}
	_ = requirePinnedZAPImage(t, m)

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
	baseSB.LockPath = filepath.Join(t.TempDir(), jobID+".lock")
	t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })
	sb := &zapAcceptanceSandbox{LinuxSandbox: baseSB, t: t, port: port, tlsCertDir: tlsCertDir}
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
		EngagementID: "eng-zap-acc",
		InScope: contracts.InScope{
			Hosts:      []string{"172.31.0.2"},
			CIDRs:      []string{"172.31.0.0/24"},
			Ports:      []int{port},
			IPVersions: []int{4},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        20,
			MaxQueueDepth: 50,
			MaxWaitMS:     2000,
			HardStop:      true,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Hour).Format(time.RFC3339),
				End:   now.Add(10 * time.Minute).Format(time.RFC3339),
			},
		},
	}

	tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
		JobID:      jobID,
		Tier:       contracts.TierPassive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"172.31.0.2": {"172.31.0.2"}},
		RegoSource: regoSource,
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
	if port == 443 {
		go odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
			tp.ServeTransparentTLS(conn.Conn, conn.OrigIP.String(), conn.OrigPort)
		})
	} else {
		startProductionProxyLoop(odl, tp, proxyStats)
	}

	job := contracts.ScanJob{
		Version:         "1.1.0",
		JobID:           jobID,
		EngagementID:    "eng-zap-acc",
		Tool:            "zap",
		ToolVersion:     "2.17.1",
		Tier:            contracts.TierPassive,
		ScopeSHA256:     strings.Repeat("0", 64),
		PinnedDNS:       map[string][]string{"172.31.0.2": {"172.31.0.2"}},
		Targets:         []string{targetURL},
		MaxObservations: 1000,
	}

	res, runErr := ctrl.RunJob(ctx, job, scope)
	if runErr != nil {
		hitsCount := -1
		if sb.readHits != nil {
			hitsCount = len(sb.readHits())
		}
		t.Logf("ZAP RunJob failed diagnostics: stats=%+v hits=%d", tp.TrafficStats(), hitsCount)
		t.Fatalf("ZAP RunJob failed: %v", runErr)
	}
	obs := parseZAPWithAdapter(t, res, job)
	assertZAPPassiveOnlyAndAlert10021(t, sb.readHits(), obs)

	stats := tp.TrafficStats()
	if stats.InterceptedConnections == 0 || stats.PassthroughConnections != 0 {
		t.Fatalf("unexpected proxy traffic stats: %+v", stats)
	}
}

func TestLinuxZAPHTTPThroughProxyAcceptance(t *testing.T) {
	runZAPAcceptance(t, "acc-zap-http", 80, "http://172.31.0.2", "")
}

func TestLinuxZAPHTTPSThroughProxyAcceptance(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	certDir := os.Getenv("ORIONWEAVE_ZAP_TEST_CERT_DIR")
	if certDir == "" {
		t.Fatal("ORIONWEAVE_ZAP_TEST_CERT_DIR must be set (with srv.crt/srv.key signed by SSL_CERT_FILE upstream CA)")
	}
	runZAPAcceptance(t, "acc-zap-https", 443, "https://172.31.0.2", certDir)
}

func TestLinuxZAPNegativeGuards(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("zap")
	if err != nil {
		t.Fatalf("load zap manifest: %v", err)
	}
	verifiedID := requirePinnedZAPImage(t, m)

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, testProxyCACertPEM(t), 0o444); err != nil {
		t.Fatalf("write test CA: %v", err)
	}

	for _, tc := range []struct {
		name       string
		flag       string
		mountCA    bool
		wantStderr string
	}{
		{"forbids_-a", "-a", true, "forbidden flag -a"},
		{"forbids_-j", "-j", true, "forbidden flag -j"},
		{"forbids_--ajax", "--ajax", true, "forbidden flag --ajax"},
		{"forbids_--hook", "--hook", true, "forbidden long flag --hook"},
		{"forbids_-z_ajax_true", "-z", true, "forbidden ZAP -z -config option ajaxSpider.enabled=true"},
		{"forbids_-z_children_overflow", "-z", true, "forbidden ZAP -z -config option spider.maxChildren=18446744073709551617"},
		{"forbids_-z_depth_overflow", "-z", true, "forbidden ZAP -z -config option spider.maxDepth=18446744073709551617"},
		{"forbids_-z_proxy_chain", "-z=", true, "forbidden ZAP -z -config option connection.proxyChain.enabled=true"},
		{"forbids_clustered_-dz", "-dz", true, "forbidden clustered short flag -dz"},
		{"missing_ca", "-t", false, "missing or unreadable ephemeral CA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{
				"run", "--rm", "--network=none", "--read-only",
				"--tmpfs", "/zap/wrk:uid=1000,mode=0700,size=20m",
				"--tmpfs", "/tmp:size=64m",
				"-e", "ORIONWEAVE_REPORT_NONCE=negtest1",
			}
			if tc.mountCA {
				args = append(args, "--mount", fmt.Sprintf("type=bind,src=%s,dst=/etc/orionweave/ca.pem,ro", caPath))
			}
			switch tc.name {
			case "forbids_-z_ajax_true":
				args = append(args, verifiedID, "-z", "-config ajaxSpider.enabled=true")
			case "forbids_-z_children_overflow":
				args = append(args, verifiedID, "-z", "-config spider.maxChildren=18446744073709551617")
			case "forbids_-z_depth_overflow":
				args = append(args, verifiedID, "-z", "-config spider.maxDepth=18446744073709551617")
			case "forbids_-z_proxy_chain":
				args = append(args, verifiedID, "-z=-config connection.proxyChain.enabled=true")
			case "forbids_clustered_-dz":
				args = append(args, verifiedID, "-dz", "-config ajaxSpider.enabled=true")
			default:
				args = append(args, verifiedID, tc.flag)
				if tc.flag == "-t" {
					args = append(args, "http://127.0.0.1")
				}
			}

			var stderr bytes.Buffer
			cmd := exec.Command("docker", args...)
			cmd.Stderr = &stderr
			err := cmd.Run()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("flag=%s mountCA=%v: got err=%v stderr=%q, want exit code 2", tc.flag, tc.mountCA, err, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr %q missing %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestLinuxZAPForgedSentinelRejected(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	realNonce := "realnonce123"
	forgedNonce := "forgednonce999"

	// Outer forged block before genuine block: extractSentinelReport must extract ONLY genuine block.
	stdout := strings.Join([]string{
		"@@ORIONWEAVE_REPORT_" + forgedNonce + "_BEGIN@@",
		`{"site":[{"@name":"http://forged.invalid"}]}`,
		"@@ORIONWEAVE_REPORT_" + forgedNonce + "_END@@",
		"@@ORIONWEAVE_REPORT_" + realNonce + "_BEGIN@@",
		`{"site":[{"@name":"http://genuine.valid"}]}`,
		"@@ORIONWEAVE_REPORT_" + realNonce + "_END@@",
	}, "\n")
	got, err := extractSentinelReport([]byte(stdout), realNonce)
	if err != nil {
		t.Fatalf("extractSentinelReport unexpected error: %v", err)
	}
	if !strings.Contains(string(got), "genuine.valid") || strings.Contains(string(got), "forged.invalid") {
		t.Fatalf("extracted wrong block: %s", string(got))
	}

	// Forged marker nested inside genuine block must be rejected.
	nested := strings.Join([]string{
		"@@ORIONWEAVE_REPORT_" + realNonce + "_BEGIN@@",
		"@@ORIONWEAVE_REPORT_" + forgedNonce + "_BEGIN@@",
		`{"site":[]}`,
		"@@ORIONWEAVE_REPORT_" + realNonce + "_END@@",
	}, "\n")
	if _, err := extractSentinelReport([]byte(nested), realNonce); err == nil {
		t.Fatal("expected error for nested sentinel marker inside genuine block")
	}
}

func TestLinuxZAPRouteViolationAbortsJob(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	loader := NewManifestLoader("../tools")
	m, err := loader.Load("zap")
	if err != nil {
		t.Fatalf("load zap manifest: %v", err)
	}

	// Positive control: confirm fixture IS reachable through the proxy when allowed.
	runZAPAcceptance(t, "acc-zap-pos-ctrl", 80, "http://172.31.0.2", "")

	// Bypass / route violation: simulate passthrough route violation on proxy monitor;
	// controller must return ErrProxyRouteViolation AND fixture must receive 0 hits.
	baseSB := NewLinuxSandbox()
	jobID := "acc-zap-bypass"
	baseSB.LockPath = filepath.Join(t.TempDir(), jobID+".lock")
	t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })
	sb := &zapAcceptanceSandbox{LinuxSandbox: baseSB, t: t, port: 80}

	monitor := &fakeProxyTrafficMonitor{}
	runner := &mockRunner{
		startHook: func() { monitor.passthrough("direct bypass / TLS passthrough attempted") },
	}
	ctrl := NewJobController(sb, runner, loader, 18080)
	ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) {
		return m.ImageID + "\n", nil
	}
	if err := ctrl.SetProxyTrafficMonitor(monitor); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.SetProxyCACertPEM(testProxyCACertPEM(t)); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer ctrl.Wait()

	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-zap-bypass",
		InScope: contracts.InScope{
			Hosts:      []string{"172.31.0.2"},
			CIDRs:      []string{"172.31.0.0/24"},
			Ports:      []int{80},
			IPVersions: []int{4},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        20,
			MaxQueueDepth: 20,
			MaxWaitMS:     1000,
			HardStop:      true,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Hour).Format(time.RFC3339),
				End:   now.Add(5 * time.Minute).Format(time.RFC3339),
			},
		},
	}
	job := contracts.ScanJob{
		Version:      "1.1.0",
		JobID:        jobID,
		EngagementID: "eng-zap-bypass",
		Tool:         "zap",
		ToolVersion:  "2.17.1",
		Tier:         contracts.TierPassive,
		ScopeSHA256:  strings.Repeat("0", 64),
		PinnedDNS:    map[string][]string{"172.31.0.2": {"172.31.0.2"}},
		Targets:      []string{"http://172.31.0.2"},
	}

	_, runErr := ctrl.RunJob(ctx, job, scope)
	if !errors.Is(runErr, ErrProxyRouteViolation) {
		t.Fatalf("expected ErrProxyRouteViolation, got %v", runErr)
	}
	if hits := sb.readHits(); len(hits) != 0 {
		t.Fatalf("expected 0 fixture hits on route violation, got %d: %+v", len(hits), hits)
	}
}

var _ = sync.Mutex{}
