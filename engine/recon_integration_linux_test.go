//go:build linux

package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/proxy"
)

const (
	minToolRunTimeout = 60 * time.Second
	maxToolRunTimeout = 120 * time.Second // strictly below the 10m CI step timeout even summed across tools
	imagePullTimeout  = 120 * time.Second
)

// toolRunTimeout derives a bounded per-tool execution timeout from the manifest.
// Production manifests keep their own timeout_sec; the test helper clamps to [60s, 120s].
func toolRunTimeout(m *contracts.ToolManifest) time.Duration {
	if m == nil || m.TimeoutSec <= 0 {
		return minToolRunTimeout
	}
	d := time.Duration(m.TimeoutSec) * time.Second
	if d < minToolRunTimeout {
		return minToolRunTimeout
	}
	if d > maxToolRunTimeout {
		return maxToolRunTimeout
	}
	return d
}

// runCommandWithTimeout executes name args with a bounded context timeout and
// wraps context.DeadlineExceeded so callers can match it via errors.Is.
func runCommandWithTimeout(parent context.Context, timeout time.Duration, stdin string, name string, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return stdout.String(), stderr.String(), fmt.Errorf("%s timed out after %s: %w", name, timeout, context.DeadlineExceeded)
	}
	return stdout.String(), stderr.String(), err
}

// ensureImageLocal pulls a digest-pinned image outside the tool execution timer
// so cold pulls are measured separately from tool runtime.
func ensureImageLocal(t *testing.T, manifestName, ref string) {
	t.Helper()
	if _, _, err := runCommandWithTimeout(context.Background(), 15*time.Second, "", "docker", "image", "inspect", ref); err == nil {
		t.Logf("tool %s image already local (pull_ms=0)", manifestName)
		return
	}
	start := time.Now()
	_, stderr, err := runCommandWithTimeout(context.Background(), imagePullTimeout, "", "docker", "pull", ref)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("image pull failed or timed out for %s (%s) after %s: %v\nstderr: %s", manifestName, ref, elapsed, err, stderr)
	}
	t.Logf("tool %s pull_ms=%d", manifestName, elapsed.Milliseconds())
}

func runPinnedToolDocker(t *testing.T, manifestName string, args []string, stdin string, network string, extraArgs ...string) string {
	t.Helper()
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	m, err := loader.Load(manifestName)
	if err != nil {
		t.Fatalf("load manifest %s: %v", manifestName, err)
	}
	ref := ImageRef(m)
	ensureImageLocal(t, manifestName, ref)

	dockerArgs := []string{
		"run", "--rm", "--pull=never", "-i",
		"--network", network,
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:size=32m",
		"-e", "HOME=/tmp",
	}
	dockerArgs = append(dockerArgs, extraArgs...)
	dockerArgs = append(dockerArgs, ref)
	dockerArgs = append(dockerArgs, args...)

	timeout := toolRunTimeout(&m)
	start := time.Now()
	stdout, stderr, err := runCommandWithTimeout(context.Background(), timeout, stdin, "docker", dockerArgs...)
	elapsed := time.Since(start)
	t.Logf("tool %s exec_ms=%d timeout=%s", manifestName, elapsed.Milliseconds(), timeout)
	if err != nil {
		t.Fatalf("docker run %s %v failed after %s: %v\nstdout: %s\nstderr: %s", manifestName, args, elapsed, err, stdout, stderr)
	}
	out := strings.TrimSpace(stdout)
	if out == "" {
		t.Fatalf("%s exited 0 with EMPTY stdout (silent no-targets failure!); stderr=%s", manifestName, stderr)
	}
	return out
}

func TestToolRunTimeout_Bounds(t *testing.T) {
	cases := []struct {
		name string
		m    *contracts.ToolManifest
		want time.Duration
	}{
		{"nil manifest", nil, minToolRunTimeout},
		{"zero timeout", &contracts.ToolManifest{TimeoutSec: 0}, minToolRunTimeout},
		{"negative timeout", &contracts.ToolManifest{TimeoutSec: -10}, minToolRunTimeout},
		{"below floor", &contracts.ToolManifest{TimeoutSec: 30}, minToolRunTimeout},
		{"exact floor", &contracts.ToolManifest{TimeoutSec: 60}, 60 * time.Second},
		{"within bounds", &contracts.ToolManifest{TimeoutSec: 90}, 90 * time.Second},
		{"exact cap", &contracts.ToolManifest{TimeoutSec: 120}, maxToolRunTimeout},
		{"above cap (katana 300s)", &contracts.ToolManifest{TimeoutSec: 300}, maxToolRunTimeout},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := toolRunTimeout(tc.m); got != tc.want {
				t.Fatalf("toolRunTimeout(%+v) = %s, want %s", tc.m, got, tc.want)
			}
		})
	}
}

func TestRunCommandWithTimeout_KillsHang(t *testing.T) {
	start := time.Now()
	_, _, err := runCommandWithTimeout(context.Background(), 50*time.Millisecond, "", "sleep", "5")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("hang was not killed promptly: elapsed=%s", elapsed)
	}
}

func startLabHTTPSServer(t *testing.T, addr string) (int, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lab.example.com"},
		DNSNames:     []string{"lab.example.com", "alt.example.com"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp4", addr, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>OrionLab</title></head><body><a href="/api/ping">ping</a></body></html>`))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }
}

func startLabHTTPServer(t *testing.T, addr string, hits *atomic.Int32) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("http listen: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits != nil {
				hits.Add(1)
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>OrionLab</title></head><body><a href="/api/ping">ping</a></body></html>`))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }
}

func startLabDNSServer(t *testing.T, addr string, answerIP [4]byte) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("dns listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 512)
		for {
			n, raddr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}
			if n < 12 {
				continue
			}
			// Walk question section.
			pos := 12
			for pos < n && buf[pos] != 0 {
				pos += int(buf[pos]) + 1
			}
			if pos+5 > n {
				continue
			}
			qend := pos + 5
			qtype := binary.BigEndian.Uint16(buf[pos+1 : pos+3])

			resp := make([]byte, 0, qend+16)
			resp = append(resp, buf[:qend]...)
			resp[2] = 0x81
			resp[3] = 0x80
			if qtype == 1 { // A record
				binary.BigEndian.PutUint16(resp[6:8], 1)
				ans := []byte{
					0xc0, 0x0c, // pointer to question name
					0x00, 0x01, // type A
					0x00, 0x01, // class IN
					0x00, 0x00, 0x00, 0x3c, // TTL 60s
					0x00, 0x04, // rdlength 4
					answerIP[0], answerIP[1], answerIP[2], answerIP[3],
				}
				resp = append(resp, ans...)
			} else {
				binary.BigEndian.PutUint16(resp[6:8], 0)
			}
			_, _ = pc.WriteTo(resp, raddr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, func() {
		close(done)
		_ = pc.Close()
	}
}

func assertValidJSONLine(t *testing.T, tool, out string) {
	t.Helper()
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err == nil {
			return
		}
	}
	t.Fatalf("%s did not emit any valid JSONL object; output:\n%s", tool, out)
}

func TestLinuxReconRealToolsIntegration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on Linux CI")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}

	loader := NewManifestLoader(filepath.Join("..", "tools"))
	var labHits atomic.Int32
	httpPort, stopHTTP := startLabHTTPServer(t, "127.0.0.1:0", &labHits)
	defer stopHTTP()
	tlsPort, stopTLS := startLabHTTPSServer(t, "127.0.0.1:0")
	defer stopTLS()
	dnsPort, stopDNS := startLabDNSServer(t, "127.0.0.1:0", [4]byte{93, 184, 216, 34})
	defer stopDNS()

	// 1. httpx (real pinned image + BuildURLArgv)
	t.Run("httpx", func(t *testing.T) {
		m, err := loader.Load("httpx")
		if err != nil {
			t.Fatal(err)
		}
		url := fmt.Sprintf("http://127.0.0.1:%d/", httpPort)
		argv, err := BuildURLArgv(m, []string{url}, []uint16{uint16(httpPort)}, 10)
		if err != nil {
			t.Fatal(err)
		}
		out := runPinnedToolDocker(t, "httpx", argv, "", "host")
		assertValidJSONLine(t, "httpx", out)
		if !strings.Contains(out, "OrionLab") {
			t.Fatalf("httpx output missing lab title 'OrionLab':\n%s", out)
		}
		if labHits.Load() == 0 {
			t.Fatal("lab HTTP server received 0 hits from httpx")
		}
		obs := parseReconAdapterObs(t, "httpx", out)
		if len(obs) == 0 || !strings.Contains(obs[0].Target, fmt.Sprintf(":%d", httpPort)) {
			t.Fatalf("httpx_adapter parsed unexpected observations: %+v", obs)
		}
	})

	// 2. katana (real pinned image + BuildURLArgv)
	t.Run("katana", func(t *testing.T) {
		m, err := loader.Load("katana")
		if err != nil {
			t.Fatal(err)
		}
		url := fmt.Sprintf("http://127.0.0.1:%d/", httpPort)
		argv, err := BuildURLArgv(m, []string{url}, []uint16{uint16(httpPort)}, 10)
		if err != nil {
			t.Fatal(err)
		}
		out := runPinnedToolDocker(t, "katana", argv, "", "host")
		assertValidJSONLine(t, "katana", out)
		if !strings.Contains(out, "/api/ping") {
			t.Fatalf("katana output missing crawled link '/api/ping':\n%s", out)
		}
		obs := parseReconAdapterObs(t, "katana", out)
		foundPing := false
		for _, o := range obs {
			if strings.Contains(o.Target, "/api/ping") || strings.Contains(o.Title, "/api/ping") {
				foundPing = true
				break
			}
		}
		if len(obs) == 0 || !foundPing {
			t.Fatalf("katana_adapter missing crawled '/api/ping' observation: %+v\nraw:\n%s", obs, out)
		}
	})

	// 3. tlsx (real pinned image + BuildArgv with -u)
	t.Run("tlsx", func(t *testing.T) {
		m, err := loader.Load("tlsx")
		if err != nil {
			t.Fatal(err)
		}
		argv, err := BuildArgv(m, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, []uint16{uint16(tlsPort)}, 10)
		if err != nil {
			t.Fatal(err)
		}
		out := runPinnedToolDocker(t, "tlsx", argv, "", "host")
		assertValidJSONLine(t, "tlsx", out)
		if !strings.Contains(out, "lab.example.com") {
			t.Fatalf("tlsx output missing lab cert CN/SAN 'lab.example.com':\n%s", out)
		}
	})

	// 4. dnsx (real pinned image, stdin input, local lab DNS server)
	t.Run("dnsx", func(t *testing.T) {
		m, err := loader.Load("dnsx")
		if err != nil {
			t.Fatal(err)
		}
		argv, err := BuildDomainArgv(m, []string{"lab.example.com"}, nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		// Point dnsx at the local lab DNS server for this test only.
		argv = append(argv, "-r", fmt.Sprintf("127.0.0.1:%d", dnsPort))
		out := runPinnedToolDocker(t, "dnsx", argv, "lab.example.com\n", "host")
		assertValidJSONLine(t, "dnsx", out)
		if !strings.Contains(out, "93.184.216.34") {
			t.Fatalf("dnsx output missing resolved A record '93.184.216.34':\n%s", out)
		}
		obs := parseReconAdapterObs(t, "dnsx", out)
		if len(obs) == 0 || !strings.Contains(obs[0].Title+fmt.Sprint(obs[0].Metadata), "93.184.216.34") {
			t.Fatalf("dnsx_adapter missing resolved A record '93.184.216.34': %+v", obs)
		}
	})

	// 5. cdncheck (real pinned image + BuildArgv with -i, offline)
	t.Run("cdncheck", func(t *testing.T) {
		m, err := loader.Load("cdncheck")
		if err != nil {
			t.Fatal(err)
		}
		argv, err := BuildArgv(m, []netip.Addr{netip.MustParseAddr("104.21.48.1")}, nil, 10)
		if err != nil {
			t.Fatal(err)
		}
		out := runPinnedToolDocker(t, "cdncheck", argv, "", "none")
		assertValidJSONLine(t, "cdncheck", out)
		if !strings.Contains(strings.ToLower(out), "cloudflare") {
			t.Fatalf("cdncheck output missing expected provider 'cloudflare':\n%s", out)
		}
	})

	// 6. naabu (real pinned image, TCP connect scan against lab HTTP port + adapter parse)
	t.Run("naabu", func(t *testing.T) {
		m, err := loader.Load("naabu")
		if err != nil {
			t.Fatal(err)
		}
		argv, err := BuildArgv(m, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, []uint16{uint16(httpPort)}, 10)
		if err != nil {
			t.Fatal(err)
		}
		out := runPinnedToolDocker(t, "naabu", argv, "", "host")
		assertValidJSONLine(t, "naabu", out)
		obs := parseReconAdapterObs(t, "naabu", out)
		wantPort := fmt.Sprintf("127.0.0.1:%d", httpPort)
		foundPort := false
		for _, o := range obs {
			if strings.Contains(o.Target, wantPort) || strings.Contains(o.Title, wantPort) {
				foundPort = true
				break
			}
		}
		if len(obs) == 0 || !foundPort {
			t.Fatalf("naabu_adapter missing open port %q: %+v", wantPort, obs)
		}
	})
}

func parseReconAdapterObs(t *testing.T, tool string, rawOut string) []contracts.Observation {
	t.Helper()
	rawFile := filepath.Join(t.TempDir(), tool+".jsonl")
	if err := os.WriteFile(rawFile, []byte(rawOut), 0o600); err != nil {
		t.Fatal(err)
	}
	pyBin := os.Getenv("ORIONWEAVE_PYTHON")
	if pyBin == "" {
		pyBin = "python3"
	}
	script := fmt.Sprintf(
		"import json, pathlib, sys; from orionweave_contracts.models import ScanJob; import %s_adapter as a; "+
			"job = ScanJob(version='1.0.0', job_id='e2e-%s', engagement_id='eng-e2e', tool=%q, tier='safe-active', scope_sha256='0'*64, pinned_dns={}, targets=['127.0.0.1']); "+
			"obs = a.parse(pathlib.Path(sys.argv[1]), job); "+
			"print(json.dumps([o.model_dump(mode='json') for o in obs]))",
		tool, tool, tool,
	)
	cmd := exec.Command(pyBin, "-c", script, rawFile)
	cmd.Env = append(os.Environ(), "PYTHONPATH=../contracts/python:../adapters")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s_adapter parse failed: %v\n%s", tool, err, string(out))
	}
	var obs []contracts.Observation
	if err := json.Unmarshal(out, &obs); err != nil {
		t.Fatalf("unmarshal %s_adapter output: %v\n%s", tool, err, string(out))
	}
	return obs
}

type labScopeGate struct {
	allowedHost string
}

func (g labScopeGate) IsHostAllowed(_ context.Context, host string, _ contracts.ScopeRecord) (AssetDecision, string) {
	if strings.EqualFold(strings.TrimSuffix(host, "."), g.allowedHost) {
		return DecisionAllowed, "explicitly in scope"
	}
	return DecisionBlocked, "out of scope lab host"
}

func (g labScopeGate) IsURLAllowed(_ context.Context, rawURL string, _ contracts.ScopeRecord) (AssetDecision, string) {
	if strings.Contains(rawURL, "evil.example.org") {
		return DecisionBlocked, "out of scope URL"
	}
	return DecisionAllowed, "in scope lab URL"
}

// TestLinuxReconChainEndToEnd drives the real ReconOrchestrator + ControllerReconStepRunner
// through JobController (enforcing sandbox ops, flock, Stdin for dnsx, AllowIntelEgress=false
// skipping subfinder, out-of-scope blocking, and hash-chained audit verification).
func TestLinuxReconChainEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on Linux CI")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}

	loader := NewManifestLoader(filepath.Join("..", "tools"))
	sb := &mockSandbox{}
	crunner := &mockRunner{
		captureData: []byte(`{"host":"lab.example.com","a":["93.184.216.34"]}` + "\n"),
	}
	ctrl := NewJobController(sb, crunner, loader, 8080)
	now := time.Now().UTC()
	ctrl.nowFn = func() time.Time { return now }
	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}

	runner := NewControllerReconStepRunner(ctrl, loader, "e2e", map[string][]string{
		"lab.example.com": {"93.184.216.34"},
	})

	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-e2e-lab",
		InScope: contracts.InScope{
			Hosts:          []string{"lab.example.com", "evil.example.org"},
			Ports:          []int{80, 443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue",
		},
		OutOfScope: contracts.OutOfScope{
			Hosts:         []string{"evil.example.org"},
			DangerousURLs: []string{"/logout"},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 10,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Hour).Format(time.RFC3339),
				End:   now.Add(2 * time.Hour).Format(time.RFC3339),
			},
			HardStop: true,
		},
		AllowIntelEgress: false,
	}

	orch := NewReconOrchestrator(labScopeGate{allowedHost: "lab.example.com"}, runner, ReconConfig{RunID: "e2e-run-1"})
	res, err := orch.Run(context.Background(), scope)
	if err != nil {
		t.Fatalf("ReconOrchestrator.Run: %v", err)
	}

	if err := VerifyAuditChain(res.AuditLog); err != nil {
		t.Fatalf("VerifyAuditChain failed: %v", err)
	}

	stepStatus := make(map[string]string, len(res.StepResults))
	for _, sr := range res.StepResults {
		stepStatus[sr.Tool] = sr.Status
	}
	if stepStatus["subfinder"] != "skipped" {
		t.Fatalf("expected subfinder skipped when AllowIntelEgress=false, got %q", stepStatus["subfinder"])
	}
	if stepStatus["dnsx"] != "completed" {
		t.Fatalf("expected dnsx completed via JobController + stdin, got %+v", res.StepResults)
	}

	if !sb.createCalled || sb.teardownCalled.Load() == 0 || sb.verifyCalled.Load() == 0 {
		t.Fatalf("expected CreateNetns, Teardown, VerifyClean called: create=%v teardown=%d verify=%d",
			sb.createCalled, sb.teardownCalled.Load(), sb.verifyCalled.Load())
	}

	foundOOSBlocked := false
	for _, b := range res.Blocked {
		if b.Value == "evil.example.org" {
			foundOOSBlocked = true
			break
		}
	}
	if !foundOOSBlocked {
		t.Fatalf("expected evil.example.org blocked in audit log, got %+v", res.Blocked)
	}
}

// ---------------------------------------------------------------------------
// Phase 2 integration tests: real sandbox, real Docker, real nft
// ---------------------------------------------------------------------------

// requireRealSandboxDepsOrFatal gates integration tests that need root, docker,
// iptables, conntrack, and runsc. When ORIONWEAVE_REQUIRE_SANDBOX=1 (set in
// linux-spikes CI), missing deps are fatal so silent skips cannot hide failures.
func requireRealSandboxDepsOrFatal(t *testing.T) {
	t.Helper()
	fatal := os.Getenv("ORIONWEAVE_REQUIRE_SANDBOX") == "1"
	if os.Geteuid() != 0 {
		if fatal {
			t.Fatal("requires root")
		}
		t.Skip("requires root")
	}
	for _, bin := range []string{"docker", "iptables", "conntrack", "runsc"} {
		if _, err := exec.LookPath(bin); err != nil {
			if fatal {
				t.Fatalf("%s not found", bin)
			}
			t.Skipf("%s not found", bin)
		}
	}
}

// resolveImageDigest pulls an image and returns its digest-pinned reference
// (e.g. "docker.io/library/python@sha256:abc...") suitable for
// DockerContainerRunner which rejects un-pinned refs.
func resolveImageDigest(t *testing.T, image string) string {
	t.Helper()
	if out, err := exec.Command("docker", "pull", image).CombinedOutput(); err != nil {
		t.Fatalf("docker pull %s: %v (%s)", image, err, string(out))
	}
	out, err := exec.Command("docker", "inspect", "--format", "{{index .RepoDigests 0}}", image).Output()
	if err != nil {
		t.Fatalf("docker inspect RepoDigests %s: %v", image, err)
	}
	ref := strings.TrimSpace(string(out))
	if ref == "" || !strings.Contains(ref, "@sha256:") {
		t.Fatalf("no pinned digest for %s: got %q", image, ref)
	}
	return ref
}

func loadRegoSourceForIntegration(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	return string(b)
}

// readNftCounterSafe reads an nft counter without calling t.Fatal.
// Returns -1 on any error (used in defer paths where Fatal is unsafe).
func readNftCounterSafe(table, counter string) int64 {
	out, err := exec.Command("nft", "list", "counter", "inet", table, counter).CombinedOutput()
	if err != nil {
		return -1
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "packets" && i+1 < len(fields) {
			var n int64
			if _, err := fmt.Sscanf(fields[i+1], "%d", &n); err == nil {
				return n
			}
			return -1
		}
	}
	return -1
}

// testLabSandbox wraps a real LinuxSandbox, starts a lab HTTP target at
// 172.31.0.2:80 after CreateNetns, and captures nft counters before Teardown.
type testLabSandbox struct {
	*LinuxSandbox
	t                *testing.T
	redirectCnt      int64
	dropCnt          int64
	rulesDump        string
	countersCaptured bool
}

type diagnosticContainerRunner struct {
	*DockerContainerRunner
	t *testing.T
}

func (r *diagnosticContainerRunner) Create(ctx context.Context, spec ContainerSpec) (string, error) {
	r.t.Logf("container create: image=%s command=%q network=%s", spec.Image, spec.Command, spec.NetworkMode)
	return r.DockerContainerRunner.Create(ctx, spec)
}

func (r *diagnosticContainerRunner) Wait(ctx context.Context, containerID string) (ContainerResult, error) {
	result, err := r.DockerContainerRunner.Wait(ctx, containerID)
	if err == nil {
		return result, nil
	}
	diagCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	inspect, inspectErr := exec.CommandContext(diagCtx, "docker", "inspect", "--format",
		"{{.State.Status}}|{{.State.ExitCode}}|{{.Path}}|{{json .Args}}", containerID).CombinedOutput()
	logs, logsTrunc, logsErr := r.DockerContainerRunner.CaptureStdout(diagCtx, containerID, 64*1024)
	r.t.Logf("container wait failure diagnostics: inspect=%q inspect_err=%v logs=%q logs_truncated=%v logs_err=%v",
		strings.TrimSpace(string(inspect)), inspectErr, string(logs), logsTrunc, logsErr)
	return result, err
}

type proxyLoopStats struct {
	mu              sync.Mutex
	accepted        int
	originalDstErrs []string
	originalDests   []string
	requests        int
}

func (s *proxyLoopStats) snapshot() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fmt.Sprintf("accepted=%d original_dst_errors=%v original_dests=%v requests=%d",
		s.accepted, s.originalDstErrs, s.originalDests, s.requests)
}

func (s *testLabSandbox) CreateNetns(ctx context.Context, jobID string) (string, error) {
	pauseID, err := s.LinuxSandbox.CreateNetns(ctx, jobID)
	if err != nil {
		return "", err
	}
	bridge, _, _, _ := JobNetworkIDs(jobID)
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	name := fmt.Sprintf("ow-lab-%d", time.Now().UnixNano())
	out, err := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name,
		"--network", netName, "--ip", "172.31.0.2",
		"--label", "orionweave.job="+jobID,
		"python:3.12-alpine", "python3", "-c",
		`import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type","text/html")
        self.end_headers()
        self.wfile.write(b'<html><head><title>Lab</title></head><body>OK</body></html>')
    def log_message(self,*a):pass
http.server.HTTPServer(("0.0.0.0",80),H).serve_forever()`,
	).CombinedOutput()
	if err != nil {
		s.t.Fatalf("start lab target: %v (%s)", err, string(out))
	}
	s.t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", "172.31.0.2:80", 200*time.Millisecond); err == nil {
			_ = c.Close()
			return pauseID, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.t.Fatal("lab target 172.31.0.2:80 did not become ready")
	return pauseID, nil
}

func (s *testLabSandbox) Teardown(ctx context.Context, jobID string) error {
	s.captureNftCounters(jobID)
	return s.LinuxSandbox.Teardown(ctx, jobID)
}

// RemoveToolRules is called immediately after the runner captures tool output.
// Capture counters first because RemoveToolRules atomically replaces the setup
// ruleset, including redirect_cnt, with the drop-only abort ruleset.
func (s *testLabSandbox) RemoveToolRules(ctx context.Context, jobID, tool string) error {
	s.captureNftCounters(jobID)
	return s.LinuxSandbox.RemoveToolRules(ctx, jobID, tool)
}

func (s *testLabSandbox) captureNftCounters(jobID string) {
	_, table, _, err := JobNetworkIDs(jobID)
	if err == nil && !s.countersCaptured {
		s.countersCaptured = true
		s.redirectCnt = readNftCounterSafe(table, "redirect_cnt")
		s.dropCnt = readNftCounterSafe(table, "default_drop_fwd")
		if out, dumpErr := exec.Command("nft", "list", "table", "inet", table).CombinedOutput(); dumpErr == nil {
			s.rulesDump = string(out)
		} else {
			s.rulesDump = fmt.Sprintf("nft dump failed: %v: %s", dumpErr, strings.TrimSpace(string(out)))
		}
	}
}

// startProductionProxyLoop uses the production OriginalDstListener.ServeAcceptLoop
// to dispatch DNAT'd connections to the transparent proxy. Replaces the test-only
// startSOOrigDstProxyLoop with the hardened production path.
func startProductionProxyLoop(odl *OriginalDstListener, tp *proxy.TransparentProxy, stats *proxyLoopStats) {
	ctx, cancel := context.WithCancel(context.Background())
	_ = cancel // ServeAcceptLoop exits when odl.Close() is called
	go odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
		stats.mu.Lock()
		stats.accepted++
		stats.originalDests = append(stats.originalDests, net.JoinHostPort(conn.OrigIP.String(), strconv.Itoa(conn.OrigPort)))
		stats.mu.Unlock()
		serveProxyConn(conn.Conn, tp, conn.OrigIP.String(), conn.OrigPort, stats)
	})
}

func serveProxyConn(c net.Conn, tp *proxy.TransparentProxy, origIP string, origPort int, stats *proxyLoopStats) {
	defer c.Close()
	untrack := tp.TrackInterceptedConnection(c)
	defer untrack()
	br := bufio.NewReader(c)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		stats.mu.Lock()
		stats.requests++
		stats.mu.Unlock()
		rec := httptest.NewRecorder()
		tp.HandleHTTP(rec, req, origIP, origPort, "")
		resp := rec.Result()
		if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
			resp.ContentLength = int64(rec.Body.Len())
		}
		_ = resp.Write(c)
		_ = resp.Body.Close()
		if req.Close || resp.Close {
			return
		}
	}
}

// TestLinuxReconChainRealSandbox proves the full chain:
// ControllerReconStepRunner → JobController → DockerContainerRunner →
// LinuxSandbox → nft DNAT → SO_ORIGINAL_DST proxy → lab HTTP target.
//
// Evidence: proxy audit events, httpx JSONL output with URLs,
// nft redirect_cnt > 0 (captured before Teardown), no leaked resources.
func TestLinuxReconChainRealSandbox(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// Reserve a port on 0.0.0.0 (DNAT'd traffic arrives addressed to GatewayIP,
	// which resolves to the bridge; 0.0.0.0 catches it in the test netns).
	// Wrap with OriginalDstListener for production SO_ORIGINAL_DST extraction,
	// GatewayIP rejection, IPv6 fail-closed, and bounded concurrency.
	rawLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	proxyPort := rawLn.Addr().(*net.TCPAddr).Port
	odl, err := WrapListener(rawLn, netip.MustParseAddr("172.31.0.1"), AcceptLoopConfig{ConnLimit: 64})
	if err != nil {
		rawLn.Close()
		t.Fatalf("wrap listener: %v", err)
	}
	defer odl.Close()

	sb := &testLabSandbox{
		LinuxSandbox: NewLinuxSandbox(),
		t:            t,
	}
	sb.LinuxSandbox.LockPath = filepath.Join(t.TempDir(), "chain.lock")

	runner := &diagnosticContainerRunner{DockerContainerRunner: NewDockerContainerRunner(), t: t}
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	ctrl := NewJobController(sb, runner, loader, proxyPort)
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("controller start: %v", err)
	}
	defer ctrl.Wait()

	// Scope allows lab target 172.31.0.2:80.
	// 172.31.0.0/24 is in private 172.16.0.0/12 — CIDRs required for SSRF guard.
	regoSource := loadRegoSourceForIntegration(t)
	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-chain-test",
		InScope: contracts.InScope{
			Hosts:      []string{"172.31.0.2"},
			CIDRs:      []string{"172.31.0.0/24"},
			Ports:      []int{80},
			IPVersions: []int{4},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        50,
			MaxQueueDepth: 10,
			MaxWaitMS:     500,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Hour).Format(time.RFC3339),
				End:   now.Add(time.Hour).Format(time.RFC3339),
			},
		},
	}

	var auditEvents []proxy.AuditEvent
	var auditMu sync.Mutex
	tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
		JobID:      "chain-httpx-1",
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"172.31.0.2": {"172.31.0.2"}},
		RegoSource: regoSource,
		AuditSink: func(ev proxy.AuditEvent) {
			auditMu.Lock()
			auditEvents = append(auditEvents, ev)
			auditMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("create proxy: %v", err)
	}
	if err := ctrl.SetProxyTrafficMonitor(tp); err != nil {
		t.Fatalf("wire proxy traffic monitor: %v", err)
	}
	if err := ctrl.SetProxyCACertPEM(tp.CACertPEM()); err != nil {
		t.Fatalf("wire proxy CA trust: %v", err)
	}

	proxyStats := &proxyLoopStats{}
	startProductionProxyLoop(odl, tp, proxyStats)

	reconRunner := NewControllerReconStepRunner(
		ctrl, loader, "chain",
		map[string][]string{"172.31.0.2": {"172.31.0.2"}},
	)
	targets := []ScopedAsset{{Value: "http://172.31.0.2", Decision: DecisionAllowed}}
	out, err := reconRunner.RunStep(ctx, "httpx", targets, []int{80}, scope)
	if err != nil {
		auditMu.Lock()
		auditSnapshot := append([]proxy.AuditEvent(nil), auditEvents...)
		auditMu.Unlock()
		t.Fatalf("RunStep httpx: %v; redirect_cnt=%d; proxy=%s; audit=%+v; nft_rules=%s",
			err, sb.redirectCnt, proxyStats.snapshot(), auditSnapshot, sb.rulesDump)
	}

	// Evidence (a): httpx produced URL output.
	if len(out.URLs) == 0 {
		t.Fatal("httpx produced no URLs in JSONL output")
	}
	if out.ProxyTraffic.InterceptedConnections == 0 || out.ProxyTraffic.PassthroughConnections != 0 {
		t.Fatalf("job result does not prove intercepted-only proxy path: %+v", out.ProxyTraffic)
	}

	// Evidence (b): proxy recorded allowed audit events.
	auditMu.Lock()
	var allowedCount int
	for _, ev := range auditEvents {
		if ev.Allowed {
			allowedCount++
		}
	}
	totalAudit := len(auditEvents)
	auditMu.Unlock()
	if totalAudit == 0 {
		t.Fatal("no proxy audit events recorded — DNAT may not have reached proxy")
	}
	if allowedCount == 0 {
		t.Fatalf("all %d audit events were blocked; expected at least one allowed", totalAudit)
	}

	// Evidence (c): nft redirect_cnt > 0 (captured by testLabSandbox before Teardown).
	if sb.redirectCnt <= 0 {
		t.Fatalf("expected nft redirect_cnt > 0, got %d", sb.redirectCnt)
	}

	// Evidence (d): no leaked bridge, nft table, network, or containers.
	// RunJob calls VerifyClean internally; this post-hoc check is defense in depth.
	bridge, table, _, _ := JobNetworkIDs("chain-httpx-1")
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	if _, statErr := os.Stat(filepath.Join("/sys/class/net", bridge)); statErr == nil {
		t.Fatalf("leaked bridge interface %s", bridge)
	}
	nftOut, _ := exec.Command("nft", "list", "tables").Output()
	for _, line := range strings.Split(string(nftOut), "\n") {
		if strings.Contains(line, table) {
			t.Fatalf("leaked nft table %s", table)
		}
	}
	netOut, _ := exec.Command("docker", "network", "ls", "--format", "{{.Name}}").Output()
	for _, line := range strings.Split(string(netOut), "\n") {
		if strings.TrimSpace(line) == netName {
			t.Fatalf("leaked docker network %s", netName)
		}
	}
	psOut, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=orionweave.job=chain-httpx-1").Output()
	if strings.TrimSpace(string(psOut)) != "" {
		t.Fatalf("leaked containers for job chain-httpx-1: %s", strings.TrimSpace(string(psOut)))
	}
}

// TestLinuxReconNegativeScopeBlocked proves nft drops traffic to non-scope IPs
// and non-scope ports, and that the default_drop_fwd counter increments for each.
func TestLinuxReconNegativeScopeBlocked(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	ctx := context.Background()

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "negscope.lock")
	jobID := "negscope-01"
	_, table, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	t.Cleanup(func() { _ = sb.Teardown(ctx, jobID) })

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("CreateNetns: %v", err)
	}

	// In-scope target at 172.31.0.2 (ports 9090, 9091).
	targetIP, stopTarget := startTestTargetOnJobNet(t, jobID)

	// Decoy at 172.31.0.4 — non-scope IP. Must exist on the bridge so ARP
	// resolves and nft forward chain processes the SYN before dropping it.
	bridge, _, _, _ := JobNetworkIDs(jobID)
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	decoyName := fmt.Sprintf("ow-decoy-%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", decoyName,
		"--network", netName, "--ip", "172.31.0.4",
		"--label", "orionweave.job="+jobID,
		"python:3.12-alpine", "sleep", "300",
	).CombinedOutput(); err != nil {
		t.Fatalf("start decoy: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", decoyName).Run() })

	// Scope allows only targetIP:9090.
	scope := contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9090}}}
	if err := sb.SetupNftables(ctx, jobID, scope, map[string][]string{"target.test": {targetIP}}); err != nil {
		t.Fatalf("SetupNftables: %v", err)
	}
	manifest := contracts.ToolManifest{SpeaksHTTP: false}
	if err := sb.AddToolRules(ctx, jobID, manifest, 0, 12); err != nil {
		t.Fatalf("AddToolRules: %v", err)
	}

	// Read drop counter BEFORE any connection (Fix 5).
	dropBefore := readNftCounter(t, table, "default_drop_fwd")

	// Start runsc tool container.
	toolName := fmt.Sprintf("ow-tool-%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", toolName,
		"--runtime=runsc", "--network=container:"+pauseID,
		"--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user", "10001:10001",
		"python:3.12-alpine", "sleep", "300",
	).CombinedOutput(); err != nil {
		t.Fatalf("start tool: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", toolName).Run() })
	execTool := func(pyCode string) (string, error) {
		out, err := exec.Command("docker", "exec", toolName, "python3", "-c", pyCode).CombinedOutput()
		return string(out), err
	}

	// (a) Non-scope IP: 172.31.0.4:9090 — nft drops.
	_, err = execTool(`import socket; s=socket.socket(); s.settimeout(2.0); s.connect(("172.31.0.4", 9090))`)
	if err == nil {
		t.Fatal("expected connection to non-scope IP 172.31.0.4 to be blocked by nft")
	}
	dropAfterIP := readNftCounter(t, table, "default_drop_fwd")
	if dropAfterIP <= dropBefore {
		t.Fatalf("expected default_drop_fwd > %d after non-scope IP attempt, got %d", dropBefore, dropAfterIP)
	}

	// (b) Non-scope port: targetIP:9091 — nft drops.
	_, err = execTool(fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(2.0); s.connect((%q, 9091))`, targetIP))
	if err == nil {
		t.Fatalf("expected connection to non-scope port %s:9091 to be blocked", targetIP)
	}
	dropAfterPort := readNftCounter(t, table, "default_drop_fwd")
	if dropAfterPort <= dropAfterIP {
		t.Fatalf("expected default_drop_fwd > %d after non-scope port attempt, got %d", dropAfterIP, dropAfterPort)
	}

	// (c) Control: in-scope targetIP:9090 succeeds.
	out, err := execTool(fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(2.0); s.connect((%q, 9090)); print(s.recv(64).decode().strip())`, targetIP))
	if err != nil || !strings.Contains(out, "TARGET_9090") {
		t.Fatalf("expected in-scope %s:9090 to succeed, err=%v out=%q", targetIP, err, out)
	}

	_ = exec.Command("docker", "rm", "-f", toolName).Run()
	_ = exec.Command("docker", "rm", "-f", decoyName).Run()
	// The lab target is not owned by LinuxSandbox's job labels. Remove it before
	// deleting the bridge so Docker can detach the last network endpoint.
	stopTarget()
	if err := sb.Teardown(ctx, jobID); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := sb.VerifyClean(ctx, jobID); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
}

// TestLinuxRunnerCleanupOnError verifies DockerContainerRunner leaves no leaked
// containers after (a) start failure and (b) wait timeout.
func TestLinuxRunnerCleanupOnError(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	pinnedImage := resolveImageDigest(t, "python:3.12-alpine")

	t.Run("start-fails", func(t *testing.T) {
		runner := NewDockerContainerRunner()
		ctx := context.Background()
		spec := ContainerSpec{
			Image:       pinnedImage,
			Command:     []string{"/nonexistent/binary"},
			Stdin:       "trigger\n",
			NetworkMode: "none",
			CapDrop:     []string{"ALL"},
			User:        "10001:10001",
		}
		containerID, err := runner.Create(ctx, spec)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", containerID).Run() })

		err = runner.Start(ctx, containerID)
		if err == nil {
			t.Fatal("expected Start to fail with nonexistent binary")
		}

		// Remove with fresh context (not the same context that may have timed out).
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer rmCancel()
		if err := runner.Remove(rmCtx, containerID); err != nil {
			t.Fatalf("Remove after failed start: %v", err)
		}

		// Assert container is gone.
		psOut, _ := exec.Command("docker", "ps", "-aq", "--filter", "id="+containerID).Output()
		if strings.TrimSpace(string(psOut)) != "" {
			t.Fatalf("leaked container %s after start-fails + Remove", containerID)
		}
	})

	t.Run("wait-timeout", func(t *testing.T) {
		runner := NewDockerContainerRunner()
		ctx := context.Background()
		spec := ContainerSpec{
			Image:       pinnedImage,
			Command:     []string{"sleep", "300"},
			NetworkMode: "none",
			CapDrop:     []string{"ALL"},
			User:        "10001:10001",
		}
		containerID, err := runner.Create(ctx, spec)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", containerID).Run() })

		if err := runner.Start(ctx, containerID); err != nil {
			t.Fatalf("Start: %v", err)
		}

		// Wait with a 2s timeout — the container sleeps 300s, so this times out.
		waitCtx, waitCancel := context.WithTimeout(ctx, 2*time.Second)
		defer waitCancel()
		_, err = runner.Wait(waitCtx, containerID)
		if err == nil {
			t.Fatal("expected Wait to fail with deadline exceeded")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded from Wait, got: %v", err)
		}

		// Remove with FRESH context, not the expired 2s one (Fix: test 3b).
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer rmCancel()
		if err := runner.Remove(rmCtx, containerID); err != nil {
			t.Fatalf("Remove after wait-timeout: %v", err)
		}

		// Assert container is gone.
		psOut, _ := exec.Command("docker", "ps", "-aq", "--filter", "id="+containerID).Output()
		if strings.TrimSpace(string(psOut)) != "" {
			t.Fatalf("leaked container %s after wait-timeout + Remove", containerID)
		}
	})
}

// TestLinuxRunnerStdinAndStdoutCap verifies:
// (a) stdin delivery through DockerContainerRunner (truncated == false),
// (b) stdout cap via the stdin path (docker start -a -i + limitedWriter, truncated == true),
// (c) stdout cap via the docker-logs path (no stdin, docker logs + limitedWriter, truncated == true).
func TestLinuxRunnerStdinAndStdoutCap(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	pinnedImage := resolveImageDigest(t, "python:3.12-alpine")
	const stdoutCap = 4 * 1024 * 1024 // 4 MiB, matches DockerContainerRunner default

	t.Run("stdin-delivery", func(t *testing.T) {
		runner := NewDockerContainerRunner()
		ctx := context.Background()
		spec := ContainerSpec{
			Image:       pinnedImage,
			Command:     []string{"python3", "-c", "import sys; [print(line.strip()) for line in sys.stdin]"},
			Stdin:       "alpha\nbeta\ngamma\n",
			NetworkMode: "none",
			CapDrop:     []string{"ALL"},
			User:        "10001:10001",
		}
		cid, err := runner.Create(ctx, spec)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", cid).Run() })

		if err := runner.Start(ctx, cid); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if _, err := runner.Wait(ctx, cid); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		stdout, truncated, err := runner.CaptureStdout(ctx, cid, int64(stdoutCap))
		if err != nil {
			t.Fatalf("CaptureStdout: %v", err)
		}
		if truncated {
			t.Fatalf("stdin-delivery: expected truncated=false, got true")
		}
		out := string(stdout)
		for _, want := range []string{"alpha", "beta", "gamma"} {
			if !strings.Contains(out, want) {
				t.Fatalf("expected %q in stdout, got: %q", want, out)
			}
		}
	})

	t.Run("cap-stdin-path", func(t *testing.T) {
		runner := NewDockerContainerRunner()
		ctx := context.Background()
		// Write 5 MiB to stdout via stdin path; limitedWriter caps at 4 MiB.
		spec := ContainerSpec{
			Image:       pinnedImage,
			Command:     []string{"python3", "-c", "import sys; sys.stdout.write('A' * (5 * 1024 * 1024)); sys.stdout.flush()"},
			Stdin:       "trigger\n",
			NetworkMode: "none",
			CapDrop:     []string{"ALL"},
			User:        "10001:10001",
		}
		cid, err := runner.Create(ctx, spec)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", cid).Run() })

		if err := runner.Start(ctx, cid); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if _, err := runner.Wait(ctx, cid); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		stdout, truncated, err := runner.CaptureStdout(ctx, cid, int64(stdoutCap))
		if err != nil {
			t.Fatalf("CaptureStdout: %v", err)
		}
		if !truncated {
			t.Fatalf("cap-stdin-path: expected truncated=true, got false (len=%d)", len(stdout))
		}
		if int64(len(stdout)) > int64(stdoutCap) {
			t.Fatalf("expected stdout <= %d bytes, got %d", stdoutCap, len(stdout))
		}
		if int64(len(stdout)) < int64(stdoutCap)/2 {
			t.Fatalf("expected substantial output (>= %d bytes), got only %d", stdoutCap/2, len(stdout))
		}
	})

	t.Run("cap-docker-logs-path", func(t *testing.T) {
		runner := NewDockerContainerRunner()
		ctx := context.Background()
		// No Stdin → plain docker start, then CaptureStdout uses docker logs path.
		spec := ContainerSpec{
			Image:       pinnedImage,
			Command:     []string{"python3", "-c", "import sys; sys.stdout.write('B' * (5 * 1024 * 1024)); sys.stdout.flush()"},
			NetworkMode: "none",
			CapDrop:     []string{"ALL"},
			User:        "10001:10001",
		}
		cid, err := runner.Create(ctx, spec)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", cid).Run() })

		if err := runner.Start(ctx, cid); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if _, err := runner.Wait(ctx, cid); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		stdout, truncated, err := runner.CaptureStdout(ctx, cid, int64(stdoutCap))
		if err != nil {
			t.Fatalf("CaptureStdout: %v", err)
		}
		if !truncated {
			t.Fatalf("cap-docker-logs-path: expected truncated=true, got false (len=%d)", len(stdout))
		}
		if int64(len(stdout)) > int64(stdoutCap) {
			t.Fatalf("expected stdout <= %d bytes, got %d", stdoutCap, len(stdout))
		}
		if int64(len(stdout)) < int64(stdoutCap)/2 {
			t.Fatalf("expected substantial output (>= %d bytes), got only %d", stdoutCap/2, len(stdout))
		}
	})
}

// TestLinuxTLSToolsPassthroughIntegration runs the self-built, hardened
// testssl.sh and sslyze containers against a local lab HTTPS server with
// --pull=never and verifies pure JSON stdout, deterministic TLS findings,
// and truncation-free capture through limitedWriter.
func TestLinuxTLSToolsPassthroughIntegration(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	loader := NewManifestLoader(filepath.Join("..", "tools"))

	port, stop := startLabHTTPSServer(t, "127.0.0.1:0")
	defer stop()
	target := fmt.Sprintf("127.0.0.1:%d", port)

	runLocal := func(t *testing.T, image string, timeout time.Duration, args ...string) string {
		t.Helper()
		dockerArgs := append([]string{
			"run", "--rm", "--pull=never",
			"--network", "host",
			"--cap-drop=ALL",
			"--security-opt=no-new-privileges",
			"--read-only",
			"--tmpfs", "/tmp:size=64m",
			"-e", "HOME=/tmp",
			image,
		}, args...)
		start := time.Now()
		stdout, stderr, err := runCommandWithTimeout(context.Background(), timeout, "", "docker", dockerArgs...)
		t.Logf("image %s exec_ms=%d timeout=%s", image, time.Since(start).Milliseconds(), timeout)
		if err != nil {
			t.Fatalf("%s failed: %v\nstdout: %s\nstderr: %s", image, err, stdout, stderr)
		}
		var buf bytes.Buffer
		lw, err := newLimitedWriter(&buf, 4*1024*1024)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lw.Write([]byte(stdout)); err != nil {
			t.Fatal(err)
		}
		if lw.truncated {
			t.Fatalf("%s stdout unexpectedly truncated at %d bytes", image, buf.Len())
		}
		return strings.TrimSpace(buf.String())
	}

	t.Run("sslyze", func(t *testing.T) {
		m, err := loader.Load("sslyze")
		if err != nil {
			t.Fatal(err)
		}
		argv, err := BuildArgv(m, nil, []uint16{uint16(port)}, 10)
		if err != nil {
			t.Fatal(err)
		}
		argv = append(argv, target)
		out := runLocal(t, m.Image+":"+m.Version, toolRunTimeout(&m), argv...)

		var parsed struct {
			ServerScanResults []struct {
				ScanResult struct {
					TLS12 struct {
						Result struct {
							Accepted []json.RawMessage `json:"accepted_cipher_suites"`
						} `json:"result"`
					} `json:"tls_1_2_cipher_suites"`
					TLS13 struct {
						Result struct {
							Accepted []json.RawMessage `json:"accepted_cipher_suites"`
						} `json:"result"`
					} `json:"tls_1_3_cipher_suites"`
				} `json:"scan_result"`
			} `json:"server_scan_results"`
		}
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("sslyze stdout is not pure valid JSON: %v\noutput: %s", err, out)
		}
		if len(parsed.ServerScanResults) != 1 {
			t.Fatalf("expected 1 server_scan_result, got %d", len(parsed.ServerScanResults))
		}
		sr := parsed.ServerScanResults[0].ScanResult
		if len(sr.TLS12.Result.Accepted) == 0 && len(sr.TLS13.Result.Accepted) == 0 {
			t.Fatalf("expected lab TLS server to accept TLS 1.2 or 1.3 cipher suites, got none")
		}
	})

	t.Run("testssl", func(t *testing.T) {
		m, err := loader.Load("testssl")
		if err != nil {
			t.Fatal(err)
		}
		argv, err := BuildArgv(m, nil, []uint16{uint16(port)}, 10)
		if err != nil {
			t.Fatal(err)
		}
		argv = append(argv, target)
		out := runLocal(t, "orionweave/testssl:3.2.5", toolRunTimeout(&m), argv...)

		var findings []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Finding  string `json:"finding"`
		}
		if err := json.Unmarshal([]byte(out), &findings); err != nil {
			t.Fatalf("testssl stdout is not pure valid JSON array: %v\noutput: %s", err, out)
		}
		if len(findings) == 0 {
			t.Fatal("testssl returned empty findings array")
		}
		foundTLS := false
		for _, f := range findings {
			if f.ID == "TLS1_2" || f.ID == "TLS1_3" || f.ID == "cert_trust" {
				foundTLS = true
				break
			}
		}
		if !foundTLS {
			t.Fatalf("testssl output missing deterministic TLS1_2/TLS1_3/cert_trust finding: %+v", findings[:min(len(findings), 10)])
		}
	})
}

// TestLinuxCreateNetnsColdPausePull exercises CreateNetns against a real cold
// pause-image pull. Opt-in because it removes the local pause image and needs
// network access to pull it back.
func TestLinuxCreateNetnsColdPausePull(t *testing.T) {
	if os.Getenv("ORIONWEAVE_TEST_COLD_PAUSE_PULL") != "1" {
		t.Skip("set ORIONWEAVE_TEST_COLD_PAUSE_PULL=1 to run real cold pause-image pull test")
	}
	requireRealSandboxDepsOrFatal(t)
	ctx := context.Background()

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "cold-pull.lock")
	jobID := "cold-pull-01"
	t.Cleanup(func() { _ = sb.Teardown(ctx, jobID) })

	// Best-effort removal so docker run must pull the pause image and emit pull
	// diagnostics while returning the container ID.
	_ = exec.CommandContext(ctx, "docker", "rmi", "-f", sb.PauseImage).Run()

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("CreateNetns with cold pause image failed: %v", err)
	}
	parsedID, err := parseContainerID(pauseID)
	if err != nil || parsedID != pauseID {
		t.Fatalf("CreateNetns returned invalid pause container ID %q (err=%v)", pauseID, err)
	}
}
