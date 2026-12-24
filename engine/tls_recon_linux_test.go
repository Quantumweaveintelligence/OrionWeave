//go:build linux

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/proxy"
)

type tlsLabConn struct {
	TS float64 `json:"ts"`
}

func genTLSLabCertDir(t *testing.T) string {
	t.Helper()
	certDir := t.TempDir()
	_ = os.Chmod(certDir, 0o755)
	keyPath := filepath.Join(certDir, "srv.key")
	crtPath := filepath.Join(certDir, "srv.crt")
	if out, err := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
		"-keyout", keyPath, "-out", crtPath, "-days", "1", "-subj", "/CN=172.31.0.2").CombinedOutput(); err != nil {
		t.Fatalf("openssl gen cert: %v\n%s", err, string(out))
	}
	_ = os.Chmod(keyPath, 0o644)
	_ = os.Chmod(crtPath, 0o644)
	return certDir
}

func startTLSLabServer(t *testing.T, jobID string, port int, certDir string) func() []tlsLabConn {
	t.Helper()
	bridge, _, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "conns.jsonl")
	if err := os.WriteFile(logPath, nil, 0o666); err != nil {
		t.Fatalf("create conn log: %v", err)
	}
	_ = os.Chmod(logDir, 0o777)

	py := fmt.Sprintf(`
import json, socket, ssl, threading, time
LOG = "/log/conns.jsonl"
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/certs/srv.crt", "/certs/srv.key")
try:
    ctx.set_ciphers("ALL:@SECLEVEL=0")
except Exception:
    pass
try:
    ctx.minimum_version = ssl.TLSVersion.TLSv1
except Exception:
    pass
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("0.0.0.0", %d))
sock.listen(512)
lock = threading.Lock()
def handle(c):
    ts = time.time()
    with lock:
        with open(LOG, "a") as f:
            f.write(json.dumps({"ts": ts}) + "\n")
    try:
        sc = ctx.wrap_socket(c, server_side=True)
        sc.settimeout(0.2)
        try: sc.recv(1024)
        except Exception: pass
        sc.close()
    except Exception:
        try: c.close()
        except Exception: pass
while True:
    c, _ = sock.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
`, port)

	name := fmt.Sprintf("ow-tls-lab-%d", time.Now().UnixNano())
	cmd := exec.Command("docker", "run", "-d", "--rm",
		"--name", name,
		"--network", netName,
		"--ip", "172.31.0.2",
		"--label", "orionweave.job="+jobID,
		"-v", logDir+":/log:rw",
		"-v", certDir+":/certs:ro",
		"python:3.12-alpine", "python3", "-c", py,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("start TLS lab server: %v\n%s", err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	addr := net.JoinHostPort("172.31.0.2", fmt.Sprintf("%d", port))
	deadline := time.Now().Add(20 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if c, dialErr := net.DialTimeout("tcp", addr, 250*time.Millisecond); dialErr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("TLS lab server %s did not become ready", addr)
	}

	return func() []tlsLabConn {
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("read conn log: %v", err)
		}
		var out []tlsLabConn
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line == "" {
				continue
			}
			var c tlsLabConn
			if err := json.Unmarshal([]byte(line), &c); err == nil {
				out = append(out, c)
			}
		}
		return out
	}
}

type tlsLabSandbox struct {
	*LinuxSandbox
	t         *testing.T
	port      int
	certDir   string
	readConns func() []tlsLabConn
}

func (s *tlsLabSandbox) SetupNftables(ctx context.Context, jobID string, scope contracts.ScopeRecord, pinnedDNS map[string][]string) error {
	if err := s.LinuxSandbox.SetupNftables(ctx, jobID, scope, pinnedDNS); err != nil {
		return err
	}
	s.readConns = startTLSLabServer(s.t, jobID, s.port, s.certDir)
	return nil
}

func obsSignature(obs []contracts.Observation) map[string]string {
	sig := make(map[string]string, len(obs))
	for _, o := range obs {
		key := fmt.Sprintf("%s|%s|%s", o.Tool, o.CheckID, o.Target)
		sig[key] = fmt.Sprintf("%s|%s", o.Severity, o.Title)
	}
	return sig
}

func TestLinuxTLSReconPassthroughPacedParity(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	loader := NewManifestLoader("../tools")
	for _, tool := range []string{"testssl", "sslyze"} {
		m, err := loader.Load(tool)
		if err != nil {
			t.Fatalf("load %s: %v", tool, err)
		}
		if out, err := exec.Command("docker", "image", "inspect", "--format", "{{.Id}}", m.Image+":"+m.Version).Output(); err != nil || strings.TrimSpace(string(out)) == "" {
			t.Fatalf("image %s:%s not available: %v", m.Image, m.Version, err)
		}
	}

	certDir := genTLSLabCertDir(t)

	runTool := func(jobID string, maxRPS int, shared *proxy.TargetRateLimiter, tools []string) ([]contracts.Observation, []tlsLabConn, *proxy.TargetRateLimiter) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		rawLn, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		proxyPort := rawLn.Addr().(*net.TCPAddr).Port
		odl, err := WrapListener(rawLn, netip.MustParseAddr("172.31.0.1"), AcceptLoopConfig{ConnLimit: 256})
		if err != nil {
			rawLn.Close()
			t.Fatalf("WrapListener: %v", err)
		}
		defer odl.Close()

		baseSB := NewLinuxSandbox()
		baseSB.LockPath = filepath.Join(t.TempDir(), jobID+".lock")
		t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })
		sb := &tlsLabSandbox{LinuxSandbox: baseSB, t: t, port: 443, certDir: certDir}
		runner := &diagnosticContainerRunner{DockerContainerRunner: NewDockerContainerRunner(), t: t}
		ctrl := NewJobController(sb, runner, loader, proxyPort)
		if err := ctrl.Start(ctx); err != nil {
			t.Fatalf("ctrl.Start: %v", err)
		}
		defer ctrl.Wait()

		regoSource := loadRegoSourceForIntegration(t)
		now := time.Now().UTC()
		scope := contracts.ScopeRecord{
			Version:      "1.0.0",
			EngagementID: "eng-tls-pacing",
			InScope: contracts.InScope{
				Hosts:      []string{"172.31.0.2"},
				CIDRs:      []string{"172.31.0.0/24"},
				Ports:      []int{443},
				IPVersions: []int{4},
			},
			TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
			Limits: contracts.ScopeLimits{
				MaxRPS:        float64(maxRPS),
				MaxQueueDepth: 512,
				MaxWaitMS:     120000,
				HardStop:      true,
				Window: contracts.ScopeWindow{
					TZ:    "UTC",
					Start: now.Add(-time.Hour).Format(time.RFC3339),
					End:   now.Add(10 * time.Minute).Format(time.RFC3339),
				},
			},
		}

		tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
			JobID:                 jobID,
			Tier:                  contracts.TierSafeActive,
			Scope:                 scope,
			PinnedDNS:             map[string][]string{"172.31.0.2": {"172.31.0.2"}},
			RegoSource:            regoSource,
			Passthrough:           true,
			PassthroughMaxTunnels: 64,
			PassthroughMaxQueue:   512,
			SharedTargetLimiter:   shared,
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy: %v", err)
		}
		defer tp.Abort()
		if err := ctrl.SetProxyTrafficMonitor(tp); err != nil {
			t.Fatalf("SetProxyTrafficMonitor: %v", err)
		}
		go odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
			tp.ServeTransparentTLS(conn.Conn, conn.OrigIP.String(), conn.OrigPort)
		})

		stepRunner := NewControllerReconStepRunner(ctrl, loader, jobID, map[string][]string{"172.31.0.2": {"172.31.0.2"}})
		stepRunner.AdaptersDir = filepath.Clean("../adapters")

		var allObs []contracts.Observation
		for _, tool := range tools {
			out, err := stepRunner.RunStep(ctx, tool, []ScopedAsset{{Value: "172.31.0.2"}}, []int{443}, scope)
			if err != nil {
				connsCount := -1
				if sb.readConns != nil {
					connsCount = len(sb.readConns())
				}
				t.Logf("%s RunStep diagnostics (maxRPS=%d): stats=%+v lab_conns=%d", tool, maxRPS, tp.TrafficStats(), connsCount)
				t.Fatalf("%s RunStep (maxRPS=%d) failed: %v", tool, maxRPS, err)
			}
			allObs = append(allObs, out.Obs...)
		}
		stats := tp.TrafficStats()
		if stats.PassthroughRejections != 0 || stats.PassthroughConnections == 0 {
			t.Fatalf("unexpected passthrough stats (maxRPS=%d): %+v", maxRPS, stats)
		}
		return allObs, sb.readConns(), tp.TargetRateLimiter()
	}

	// Unthrottled baseline (high RPS) vs paced 20 conn/s across two TransparentProxy jobs sharing TargetRateLimiter.
	baseObs, _, _ := runTool("tls-base", 1000, nil, []string{"testssl", "sslyze"})
	shared := proxy.NewTargetRateLimiter(20, 512, 120*time.Second)
	pacedObs1, pacedConns1, _ := runTool("tls-paced-1", 20, shared, []string{"testssl"})
	pacedObs2, pacedConns2, _ := runTool("tls-paced-2", 20, shared, []string{"sslyze"})
	pacedObs := append(pacedObs1, pacedObs2...)
	pacedConns := append(pacedConns1, pacedConns2...)

	// Assert rolling 1s peak <= MaxRPS + 1 (21) with burst=1 across combined timestamps.
	var ts []time.Time
	for _, c := range pacedConns {
		sec := int64(c.TS)
		nsec := int64((c.TS - float64(sec)) * 1e9)
		ts = append(ts, time.Unix(sec, nsec))
	}
	if err := checkSlidingWindow(ts, time.Second, 21); err != nil {
		t.Fatalf("paced TLS rate bound (MaxRPS+1=21) exceeded: %v", err)
	}

	// Confirm testssl reports weak protocols (TLS 1.0 and TLS 1.1) as offered on the lab server.
	pacedSig := obsSignature(pacedObs)
	for _, key := range []string{"testssl|testssl:TLS1|172.31.0.2/172.31.0.2", "testssl|testssl:TLS1_1|172.31.0.2/172.31.0.2"} {
		val, ok := pacedSig[key]
		if !ok || !strings.Contains(strings.ToLower(val), "offered") {
			t.Fatalf("expected %s to report offered on lab server, got ok=%v val=%q", key, ok, val)
		}
	}

	// Compare finding values and severities (not only IDs).
	if !reflect.DeepEqual(obsSignature(baseObs), pacedSig) {
		t.Fatalf("parity mismatch between unthrottled and paced runs:\nbase:  %v\npaced: %v", obsSignature(baseObs), pacedSig)
	}
}
