//go:build linux

package engine

import (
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
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

func runPinnedToolDocker(t *testing.T, manifestName string, args []string, stdin string, network string, extraArgs ...string) string {
	t.Helper()
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	m, err := loader.Load(manifestName)
	if err != nil {
		t.Fatalf("load manifest %s: %v", manifestName, err)
	}
	ref := ImageRef(m)
	dockerArgs := []string{
		"run", "--rm", "-i",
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

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", dockerArgs...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker run %s %v failed: %v\nstdout: %s\nstderr: %s", manifestName, args, err, stdout.String(), stderr.String())
	}
	out := strings.TrimSpace(stdout.String())
	if out == "" {
		t.Fatalf("%s exited 0 with EMPTY stdout (silent no-targets failure!); stderr=%s", manifestName, stderr.String())
	}
	return out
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
