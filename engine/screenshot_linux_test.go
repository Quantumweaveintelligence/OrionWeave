//go:build linux

package engine

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/proxy"
)

func startScreenshotFixture(t *testing.T, jobID, ip string, ports []int) func() []string {
	t.Helper()
	bridge, _, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")
	logDir := t.TempDir()
	logPath := filepath.Join(logDir, "hits.log")
	if err := os.WriteFile(logPath, nil, 0o666); err != nil {
		t.Fatalf("create hit log: %v", err)
	}
	_ = os.Chmod(logDir, 0o777)

	var portList []string
	for _, p := range ports {
		portList = append(portList, fmt.Sprintf("%d", p))
	}

	py := fmt.Sprintf(`
import http.server, socketserver, threading, time
LOG = "/log/hits.log"
lock = threading.Lock()

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        with lock:
            with open(LOG, "a") as f:
                f.write(f"{self.server.server_port}:{self.path}\n")
        if self.path == "/redaction-test":
            body = b'''<!doctype html><html><body style="margin:0;background:#fff">
<div id="main-secret" style="position:fixed;left:20px;top:20px;width:220px;height:40px;background:#fff;color:#ef4444">Bearer secret_token_1234567890</div>
<div id="shadow-host" style="position:fixed;left:20px;top:80px;width:220px;height:40px"></div>
<iframe src="/iframe-secret" style="position:fixed;left:20px;top:140px;width:220px;height:40px;border:0"></iframe>
<script>
const sh = document.getElementById("shadow-host").attachShadow({mode:"open"});
sh.innerHTML = '<div id="sh-sec" style="width:220px;height:40px;background:#fff;color:#ef4444">api_key=abcdef1234567890</div>';
setInterval(() => {
  const m = document.getElementById("main-secret");
  if (m) { m.style.backgroundColor = "#ffffff"; m.style.color = "#ef4444"; }
}, 10);
</script></body></html>'''
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
        elif self.path == "/iframe-secret":
            body = b'<!doctype html><html><body style="margin:0;background:#fff"><input type="password" value="hunt3r2" style="width:220px;height:40px;border:0"></body></html>'
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
        elif self.path == "/port-8080":
            body = b'<!doctype html><html><body style="margin:0;background:#f8fafc"><h1>Port 8080 OK</h1></body></html>'
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
        elif self.path == "/bypass-check":
            body = b'''<!doctype html><html><body><h1>Bypass Check</h1>
<img src="http://172.31.0.4/sub.png">
<script>
try { new WebSocket("ws://172.31.0.2/ws"); } catch(_) {}
try { fetch("http://172.31.0.4/exfil"); } catch(_) {}
try { if (navigator.serviceWorker) navigator.serviceWorker.register("/sw.js"); } catch(_) {}
</script></body></html>'''
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
        elif self.path == "/slow":
            time.sleep(15)
            self.send_response(200); self.end_headers()
        else:
            self.send_response(404); self.end_headers()

class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True

for p in [%s]:
    srv = S(("0.0.0.0", p), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
while True:
    time.sleep(60)
`, strings.Join(portList, ","))

	name := fmt.Sprintf("ow-ss-fix-%s-%d", strings.ReplaceAll(ip, ".", "-"), time.Now().UnixNano())
	cmd := exec.Command("docker", "run", "-d", "--rm",
		"--name", name,
		"--network", netName,
		"--ip", ip,
		"--label", "orionweave.job="+jobID,
		"-v", logDir+":/log:rw",
		"python:3.12-alpine", "python3", "-c", py,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("start screenshot fixture %s: %v\n%s", ip, err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, ports[0]), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return func() []string {
		raw, err := os.ReadFile(logPath)
		if err != nil {
			return nil
		}
		var out []string
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line != "" {
				out = append(out, line)
			}
		}
		return out
	}
}

func TestLinuxScreenshotSandboxRedactionAndBypassGuards(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("screenshot")
	if err != nil {
		t.Fatalf("load screenshot manifest: %v", err)
	}
	if out, err := exec.Command("docker", "image", "inspect", "--format", "{{.Id}}", m.Image+":"+m.Version).Output(); err != nil || strings.TrimSpace(string(out)) == "" {
		t.Fatalf("image %s:%s not available: %v", m.Image, m.Version, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	rawLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyPort := rawLn.Addr().(*net.TCPAddr).Port
	odl, err := WrapListener(rawLn, netip.MustParseAddr("172.31.0.1"), AcceptLoopConfig{ConnLimit: 128})
	if err != nil {
		rawLn.Close()
		t.Fatalf("WrapListener: %v", err)
	}
	defer odl.Close()

	jobID := "ss-e2e"
	baseSB := NewLinuxSandbox()
	baseSB.LockPath = filepath.Join(t.TempDir(), jobID+".lock")
	t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })

	var readInFns, readOutFns []func() []string
	sb := &screenshotTestSandbox{
		LinuxSandbox: baseSB,
		onSetup: func(jID string) {
			readInFns = append(readInFns, startScreenshotFixture(t, jID, "172.31.0.2", []int{80, 8080}))
			readOutFns = append(readOutFns, startScreenshotFixture(t, jID, "172.31.0.4", []int{80}))
		},
	}

	runner := &diagnosticContainerRunner{DockerContainerRunner: NewDockerContainerRunner(), t: t}
	ctrl := NewJobController(sb, runner, loader, proxyPort)
	storeRoot := t.TempDir()
	store, err := NewEvidenceStore(EvidenceStoreConfig{RootDir: storeRoot})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.SetEvidenceStore(store)
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}
	defer ctrl.Wait()

	regoSource := loadRegoSourceForIntegration(t)
	now := time.Now().UTC()
	proxyScope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-ss-e2e",
		InScope: contracts.InScope{
			Hosts:      []string{"172.31.0.2"},
			CIDRs:      []string{"172.31.0.2/32"},
			Ports:      []int{80, 8080},
			IPVersions: []int{4},
		},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        20,
			MaxQueueDepth: 64,
			MaxWaitMS:     15000,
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
		Tier:       contracts.TierSafeActive,
		Scope:      proxyScope,
		PinnedDNS:  map[string][]string{"172.31.0.2": {"172.31.0.2"}},
		RegoSource: regoSource,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}
	defer tp.Abort()
	if err := ctrl.SetProxyTrafficMonitor(tp); err != nil {
		t.Fatalf("SetProxyTrafficMonitor: %v", err)
	}
	if err := ctrl.SetProxyCACertPEM(tp.CACertPEM()); err != nil {
		t.Fatalf("SetProxyCACertPEM: %v", err)
	}
	go odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
		tp.ServeTransparentTLS(conn.Conn, conn.OrigIP.String(), conn.OrigPort)
	})

	// Capture redaction-test (port 80), port-8080 (non-80/443), bypass-check, and out-of-scope 172.31.0.4 (403).
	urls := []string{
		"http://172.31.0.2/redaction-test",
		"http://172.31.0.2:8080/port-8080",
		"http://172.31.0.2/bypass-check",
		"http://172.31.0.4/",
	}
	results, err := CaptureScreenshots(ctx, ctrl, loader, store, jobID, proxyScope, map[string][]string{"172.31.0.2": {"172.31.0.2"}}, urls, ScreenshotConfig{})
	if err != nil {
		t.Fatalf("CaptureScreenshots: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}

	// 1. Verify redaction PNG pixels (#111827 = 17, 24, 39) for main DOM, Shadow DOM, and iframe.
	if results[0].Status != "captured" || results[0].RawPNGPath != "" {
		t.Fatalf("expected captured with raw off by default, got %+v", results[0])
	}
	pngBytes, err := os.ReadFile(filepath.Join(storeRoot, filepath.FromSlash(results[0].RedactedPNGPath)))
	if err != nil {
		t.Fatalf("read redacted png: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("decode redacted png: %v", err)
	}
	for _, pt := range []struct {
		name string
		x, y int
	}{
		{"main_dom_secret", 50, 35},
		{"shadow_dom_secret", 50, 95},
		{"iframe_password", 50, 155},
	} {
		r, g, b, _ := img.At(pt.x, pt.y).RGBA()
		if uint8(r>>8) != 0x11 || uint8(g>>8) != 0x18 || uint8(b>>8) != 0x27 {
			t.Fatalf("%s at (%d,%d) not masked to #111827: got RGB(%d,%d,%d)", pt.name, pt.x, pt.y, r>>8, g>>8, b>>8)
		}
	}

	// 2. Non-80/443 in-scope port 8080 succeeded.
	if results[1].Status != "captured" {
		t.Fatalf("expected port 8080 capture to succeed, got %+v", results[1])
	}

	// 3. Bypass-check: WebSocket/SW/out-of-scope subresources hit neither 172.31.0.4 nor /ws or /sw.js.
	if results[2].Status != "captured" {
		t.Fatalf("expected bypass-check page to capture, got %+v", results[2])
	}
	for _, fn := range readOutFns {
		if outHits := fn(); len(outHits) != 0 {
			t.Fatalf("out-of-scope fixture 172.31.0.4 received hits: %v", outHits)
		}
	}
	for _, fn := range readInFns {
		for _, h := range fn() {
			if strings.Contains(h, "/ws") || strings.Contains(h, "/sw.js") {
				t.Fatalf("blocked WebSocket or service worker reached fixture: %s", h)
			}
		}
	}

	// 4. Out-of-scope 172.31.0.4 navigation (proxy 403) marked failed, never captured.
	if results[3].Status != "failed" || results[3].RedactedPNGPath != "" {
		t.Fatalf("out-of-scope navigation must be marked failed with no PNG: %+v", results[3])
	}
}

func TestLinuxScreenshotAbortMidCapture(t *testing.T) {
	requireRealSandboxDepsOrFatal(t)
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("screenshot")
	if err != nil {
		t.Fatalf("load screenshot manifest: %v", err)
	}
	if out, err := exec.Command("docker", "image", "inspect", "--format", "{{.Id}}", m.Image+":"+m.Version).Output(); err != nil || strings.TrimSpace(string(out)) == "" {
		t.Fatalf("image %s:%s not available: %v", m.Image, m.Version, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rawLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	proxyPort := rawLn.Addr().(*net.TCPAddr).Port
	odl, err := WrapListener(rawLn, netip.MustParseAddr("172.31.0.1"), AcceptLoopConfig{ConnLimit: 64})
	if err != nil {
		rawLn.Close()
		t.Fatalf("WrapListener: %v", err)
	}
	defer odl.Close()

	jobID := "ss-abort"
	baseSB := NewLinuxSandbox()
	baseSB.LockPath = filepath.Join(t.TempDir(), jobID+".lock")
	t.Cleanup(func() { _ = baseSB.Teardown(context.Background(), jobID) })
	sb := &screenshotTestSandbox{
		LinuxSandbox: baseSB,
		onSetup: func(jID string) {
			_ = startScreenshotFixture(t, jID, "172.31.0.2", []int{80})
		},
	}

	ctrl := NewJobController(sb, NewDockerContainerRunner(), loader, proxyPort)
	store, err := NewEvidenceStore(EvidenceStoreConfig{RootDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Start(ctx); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}
	defer ctrl.Wait()

	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-ss-abort",
		InScope:      contracts.InScope{Hosts: []string{"172.31.0.2"}, CIDRs: []string{"172.31.0.2/32"}, Ports: []int{80}, IPVersions: []int{4}},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 20, MaxQueueDepth: 32, MaxWaitMS: 5000, HardStop: true,
			Window: contracts.ScopeWindow{TZ: "UTC", Start: now.Add(-time.Hour).Format(time.RFC3339), End: now.Add(2 * time.Second).Format(time.RFC3339)},
		},
	}
	tp, err := proxy.NewTransparentProxy(ctx, proxy.Config{
		JobID: jobID, Tier: contracts.TierSafeActive, Scope: scope,
		PinnedDNS: map[string][]string{"172.31.0.2": {"172.31.0.2"}}, RegoSource: loadRegoSourceForIntegration(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Abort()
	_ = ctrl.SetProxyTrafficMonitor(tp)
	_ = ctrl.SetProxyCACertPEM(tp.CACertPEM())
	go odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
		tp.ServeTransparentTLS(conn.Conn, conn.OrigIP.String(), conn.OrigPort)
	})

	start := time.Now()
	res, err := CaptureScreenshots(ctx, ctrl, loader, store, jobID, scope, map[string][]string{"172.31.0.2": {"172.31.0.2"}}, []string{"http://172.31.0.2/slow"}, ScreenshotConfig{TimeoutMS: 14000})
	if err != nil {
		t.Fatalf("CaptureScreenshots: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("window hard-stop abort took too long (%v)", elapsed)
	}
	if len(res) != 1 || res[0].Status != "failed" {
		t.Fatalf("aborted capture must be marked failed, got %+v", res)
	}
}

type screenshotTestSandbox struct {
	*LinuxSandbox
	onSetup func(jobID string)
}

func (s *screenshotTestSandbox) SetupNftables(ctx context.Context, jobID string, scope contracts.ScopeRecord, pinnedDNS map[string][]string) error {
	// Include 172.31.0.4 in nft DNAT so subresource/navigation reaches TransparentProxy for 403 testing.
	nftScope := scope
	nftScope.InScope.CIDRs = append(append([]string(nil), scope.InScope.CIDRs...), "172.31.0.4/32")
	if err := s.LinuxSandbox.SetupNftables(ctx, jobID, nftScope, pinnedDNS); err != nil {
		return err
	}
	if s.onSetup != nil {
		s.onSetup(jobID)
	}
	return nil
}
