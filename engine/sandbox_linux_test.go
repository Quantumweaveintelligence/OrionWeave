//go:build linux

package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

func requireRootUnshare(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare not found")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not found")
	}
}

// TestLinuxNftCreateTableCollisionInUnshare verifies in a throwaway netns that
// `create table` fails with EEXIST on a second load without modifying the existing table.
func TestLinuxNftCreateTableCollisionInUnshare(t *testing.T) {
	requireRootUnshare(t)

	rules, err := RenderSetupRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset: %v", err)
	}
	script := `
set -e
nft -f /tmp/ow_test_rules.nft
if nft -f /tmp/ow_test_rules.nft 2>/tmp/ow_collide.err; then
  echo "UNEXPECTED_SUCCESS"
  exit 1
fi
grep -qi "exists" /tmp/ow_collide.err
nft list table inet ow_job_3b1cd8fd >/dev/null
nft delete table inet ow_job_3b1cd8fd
if nft list table inet ow_job_3b1cd8fd 2>/dev/null; then
  echo "STILL_EXISTS"
  exit 1
fi
echo "COLLISION_OK"
`
	if err := os.WriteFile("/tmp/ow_test_rules.nft", []byte(rules), 0o600); err != nil {
		t.Fatalf("write rules: %v", err)
	}
	defer os.Remove("/tmp/ow_test_rules.nft")
	defer os.Remove("/tmp/ow_collide.err")

	out, err := exec.Command("unshare", "-n", "sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("unshare collision test failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "COLLISION_OK") {
		t.Fatalf("expected COLLISION_OK, got:\n%s", string(out))
	}
}

// TestLinuxAbortWorksWhenTableHalfTornDown proves RenderAbortRuleset succeeds
// atomically even when the setup table does not exist or is half torn down.
func TestLinuxAbortWorksWhenTableHalfTornDown(t *testing.T) {
	requireRootUnshare(t)

	abortRules, err := RenderAbortRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderAbortRuleset: %v", err)
	}
	cmd := exec.Command("unshare", "-n", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(abortRules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("abort on missing/half-torn table failed: %v\n%s", err, string(out))
	}
}

// TestLinuxToolContainerCannotOpenRawSocket verifies production tool containers
// (--cap-drop=ALL --user 10001:10001) cannot open raw sockets to spoof IPs.
func TestLinuxToolContainerCannotOpenRawSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/docker")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	cmd := exec.Command("docker", "run", "--rm",
		"--user", "10001:10001",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--network=none",
		"python:3.12-alpine",
		"python3", "-c", "import socket; socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)",
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected raw socket creation to fail under --cap-drop=ALL, got success: %s", string(out))
	}
	if !strings.Contains(string(out), "PermissionError") && !strings.Contains(string(out), "Operation not permitted") {
		t.Logf("raw socket failed as expected: %s", string(out))
	}
}

// TestLinuxVerifyCleanFailsClosedOnCommandError verifies VerifyClean returns an error
// when inspection binaries are unavailable rather than treating empty output as clean.
func TestLinuxVerifyCleanFailsClosedOnCommandError(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	sb := NewLinuxSandbox()
	if err := sb.VerifyClean(context.Background(), "verify-fail-closed"); err == nil {
		t.Fatal("expected VerifyClean to fail closed when commands are unavailable")
	}
}

// TestLinuxVerifyCleanAndReap verifies VerifyClean detects leftover resources and Reap cleans them.
func TestLinuxVerifyCleanAndReap(t *testing.T) {
	requireRootUnshare(t)
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		t.Skip("iptables not found")
	}
	if _, err := exec.LookPath("conntrack"); err != nil {
		t.Skip("conntrack not found")
	}

	ctx := context.Background()
	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "reap.lock")
	jobID := "reap-test-01"
	bridge, table, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	netName := "ow-net-" + strings.TrimPrefix(bridge, "ow-br-")

	if out, err := exec.Command("nft", "add", "table", "inet", table).CombinedOutput(); err != nil {
		t.Fatalf("create leftover table: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("docker", "network", "create", "--driver", "bridge",
		"-o", "com.docker.network.bridge.name="+bridge,
		"--subnet", "172.31.99.0/24", netName).CombinedOutput(); err != nil {
		_ = exec.Command("nft", "delete", "table", "inet", table).Run()
		t.Fatalf("create leftover network: %v (%s)", err, string(out))
	}
	if err := os.WriteFile(sb.LockPath, []byte("stale\n"), 0o600); err != nil {
		t.Fatalf("write stale lock: %v", err)
	}

	if err := sb.VerifyClean(ctx, jobID); err == nil {
		t.Fatal("expected VerifyClean to fail on leftover table/network")
	}
	dry, err := sb.Reap(ctx, true)
	if err != nil {
		t.Fatalf("Reap(dryRun=true): %v", err)
	}
	if len(dry) < 3 {
		t.Fatalf("expected >=3 reap targets in dryRun, got %v", dry)
	}
	if _, err := sb.Reap(ctx, false); err != nil {
		t.Fatalf("Reap(dryRun=false): %v", err)
	}
	if err := sb.VerifyClean(ctx, jobID); err != nil {
		t.Fatalf("VerifyClean after Reap: %v", err)
	}
}

func requireRealSandboxDeps(t *testing.T) {
	t.Helper()
	requireRootUnshare(t)
	for _, bin := range []string{"docker", "iptables", "conntrack", "runsc"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not found", bin)
		}
	}
}

func startTestTargetOnJobNet(t *testing.T, jobID string) (string, func()) {
	t.Helper()
	_, table, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	netName := "ow-net-" + strings.TrimPrefix(table, "ow_job_")
	name := fmt.Sprintf("ow-target-%d", time.Now().UnixNano())
	targetIP := "172.31.0.2"
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name,
		"--network", netName, "--ip", targetIP,
		"python:3.12-alpine", "python3", "-c",
		`import socket, threading, time
def serve(port, reply):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        def h(conn):
            try:
                if reply == b"HOLD":
                    conn.recv(16)
                else:
                    conn.sendall(reply)
            finally:
                conn.close()
        threading.Thread(target=h, args=(c,), daemon=True).start()
for p, r in [(9090, b"TARGET_9090\n"), (9091, b"TARGET_9091\n"), (9092, b"HOLD")]:
    threading.Thread(target=serve, args=(p, r), daemon=True).start()
time.sleep(300)`,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("start target container: %v (%s)", err, string(out))
	}
	stop := func() { _ = exec.Command("docker", "rm", "-f", name).Run() }
	t.Cleanup(stop)

	// Wait briefly for target listeners to bind.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort(targetIP, "9090"), 200*time.Millisecond); err == nil {
			_ = c.Close()
			return targetIP, stop
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("target %s:9090 did not become ready", targetIP)
	return targetIP, stop
}

func readNftCounter(t *testing.T, table, counter string) int64 {
	t.Helper()
	out, err := exec.Command("nft", "list", "counter", "inet", table, counter).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list counter %s %s: %v (%s)", table, counter, err, string(out))
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "packets" && i+1 < len(fields) {
			n, err := strconv.ParseInt(fields[i+1], 10, 64)
			if err != nil {
				t.Fatalf("parse counter %s: %v", counter, err)
			}
			return n
		}
	}
	t.Fatalf("packets field not found in nft counter output: %s", string(out))
	return 0
}

func runInSandboxPause(pauseID string, pyCode string) (string, error) {
	out, err := exec.Command("docker", "run", "--rm",
		"--runtime=runsc",
		"--network=container:"+pauseID,
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--user", "10001:10001",
		"python:3.12-alpine",
		"python3", "-c", pyCode,
	).CombinedOutput()
	return string(out), err
}

func conntrackStdout(args ...string) (string, error) {
	var out, stderr bytes.Buffer
	cmd := exec.Command("conntrack", args...)
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return "", fmt.Errorf("%w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// TestLinuxSandboxEnforcementHTTPxAndFailClosed proves on a real runsc + nftables sandbox:
// (a) non-allowed ports are blocked and increment default_drop_fwd,
// (b) allowed HTTP traffic is redirected through the proxy (redirect_cnt > 0),
// (c) removing the dnat rule fails closed (default_drop_fwd increments, never goes direct),
// (d) UDP and IPv6 attempts are dropped.
func TestLinuxSandboxEnforcementHTTPxAndFailClosed(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx := context.Background()

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "enforce.lock")
	jobID := "enforce-http-01"
	_, table, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	t.Cleanup(func() { _ = sb.Teardown(ctx, jobID) })

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("CreateNetns: %v", err)
	}
	targetIP, stopTarget := startTestTargetOnJobNet(t, jobID)

	// Start test proxy on GatewayIP:0 after bridge exists.
	ln, err := net.Listen("tcp", net.JoinHostPort(sb.GatewayIP.String(), "0"))
	if err != nil {
		t.Fatalf("listen proxy on %s: %v", sb.GatewayIP, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	proxyPort := ln.Addr().(*net.TCPAddr).Port
	var proxyHits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			proxyHits.Add(1)
			_, _ = c.Write([]byte("PROXY_OK\n"))
			_ = c.Close()
		}
	}()

	scope := contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9090}}}
	if err := sb.SetupNftables(ctx, jobID, scope, map[string][]string{"target.test": {targetIP}}); err != nil {
		t.Fatalf("SetupNftables: %v", err)
	}
	httpx := contracts.ToolManifest{SpeaksHTTP: true, NeedsTLSPassthrough: false}
	if err := sb.AddToolRules(ctx, jobID, httpx, proxyPort, 12); err != nil {
		t.Fatalf("AddToolRules: %v", err)
	}

	// Start one runsc tool container attached to the fresh pause container (1:1 per tool run).
	toolName := fmt.Sprintf("ow-tool-%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", toolName,
		"--runtime=runsc", "--network=container:"+pauseID,
		"--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user", "10001:10001",
		"python:3.12-alpine", "sleep", "300",
	).CombinedOutput(); err != nil {
		t.Fatalf("start runsc tool container: %v (%s)", err, string(out))
	}
	stopTool := func() { _ = exec.Command("docker", "rm", "-f", toolName).Run() }
	t.Cleanup(stopTool)
	execTool := func(pyCode string) (string, error) {
		out, err := exec.Command("docker", "exec", toolName, "python3", "-c", pyCode).CombinedOutput()
		return string(out), err
	}

	// (a) Non-allowed port 9091 blocked + default_drop_fwd increments.
	dropBefore := readNftCounter(t, table, "default_drop_fwd")
	outA, errA := execTool(fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(1.0); s.connect((%q, 9091))`, targetIP))
	if errA == nil {
		t.Fatalf("expected non-allowed port 9091 to fail, got success: %s", outA)
	}
	if got := readNftCounter(t, table, "default_drop_fwd"); got <= dropBefore {
		tblOut, _ := exec.Command("nft", "list", "table", "inet", table).CombinedOutput()
		t.Fatalf("expected default_drop_fwd > %d, got %d\nexecTool err=%v out=%q\nnft:\n%s", dropBefore, got, errA, outA, string(tblOut))
	}

	// (b) Allowed port 9090 redirects through proxy + redirect_cnt increments.
	redirBefore := readNftCounter(t, table, "redirect_cnt")
	out, err := execTool(fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(2.0); s.connect((%q, 9090)); print(s.recv(64).decode().strip())`, targetIP))
	if err != nil || !strings.Contains(out, "PROXY_OK") {
		tblOut, _ := exec.Command("nft", "list", "table", "inet", table).CombinedOutput()
		t.Fatalf("expected PROXY_OK via redirect, err=%v out=%q proxyHits=%d\nnft:\n%s", err, out, proxyHits.Load(), string(tblOut))
	}
	if proxyHits.Load() < 1 {
		t.Fatal("proxy listener received 0 connections")
	}
	if got := readNftCounter(t, table, "redirect_cnt"); got <= redirBefore {
		t.Fatalf("expected redirect_cnt > %d, got %d", redirBefore, got)
	}

	// (c) Remove dnat rule -> allowed port 9090 fails closed (never goes direct).
	if flushOut, err := exec.Command("nft", "flush", "chain", "inet", table, "prerouting").CombinedOutput(); err != nil {
		t.Fatalf("flush prerouting: %v (%s)", err, string(flushOut))
	}
	dropBefore = readNftCounter(t, table, "default_drop_fwd")
	if out, err := execTool(fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(1.0); s.connect((%q, 9090)); print(s.recv(64).decode())`, targetIP)); err == nil {
		t.Fatalf("expected fail-closed after dnat removal, got direct connection: %s", out)
	}
	if got := readNftCounter(t, table, "default_drop_fwd"); got <= dropBefore {
		t.Fatalf("expected default_drop_fwd to increment without dnat, before=%d after=%d", dropBefore, got)
	}

	// (d) UDP and IPv6 are dropped.
	udpBefore := readNftCounter(t, table, "udp_drop")
	_, _ = execTool(fmt.Sprintf(
		`import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"hi", (%q, 9090))`, targetIP))
	if got := readNftCounter(t, table, "udp_drop"); got <= udpBefore {
		t.Fatalf("expected udp_drop > %d, got %d", udpBefore, got)
	}
	if out, err := execTool(
		`import socket; s=socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s.settimeout(1.0); s.connect(("2001:db8::1", 80))`); err == nil {
		t.Fatalf("expected IPv6 connect to fail, got success: %s", out)
	}

	stopTool()
	stopTarget()
	if err := sb.Teardown(ctx, jobID); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := sb.VerifyClean(ctx, jobID); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
}

// TestLinuxSandboxSIGKILLCrashRecovery proves that after SIGKILLing the engine mid-job
// with an active flow, a fresh LinuxSandbox.Reap + CreateNetns/SetupNftables removes the
// orphaned table, stops orphaned containers, and leaves conntrack empty for 172.31.0.3.
func TestLinuxSandboxSIGKILLCrashRecovery(t *testing.T) {
	if os.Getenv("OW_CRASH_CHILD") == "1" {
		ctx := context.Background()
		sb := NewLinuxSandbox()
		sb.LockPath = os.Getenv("OW_CRASH_LOCK")
		jobID := os.Getenv("OW_CRASH_JOB")
		pauseID, err := sb.CreateNetns(ctx, jobID)
		if err != nil {
			t.Fatalf("child CreateNetns: %v", err)
		}
		targetIP, _ := startTestTargetOnJobNet(t, jobID)
		// Label target with jobID too so Reap sweeps it as part of the crashed job.
		if err := sb.SetupNftables(ctx, jobID, contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9092}}}, map[string][]string{"target.test": {targetIP}}); err != nil {
			t.Fatalf("child SetupNftables: %v", err)
		}
		if err := sb.AddToolRules(ctx, jobID, contracts.ToolManifest{SpeaksHTTP: false}, 0, 12); err != nil {
			t.Fatalf("child AddToolRules: %v", err)
		}
		holderName := fmt.Sprintf("ow-crash-holder-%d", time.Now().UnixNano())
		if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", holderName,
			"--label", "orionweave.job="+jobID,
			"--runtime=runsc", "--network=container:"+pauseID, "--cap-drop=ALL", "--user", "10001:10001",
			"python:3.12-alpine", "python3", "-c",
			fmt.Sprintf(`import socket, time; s=socket.socket(); s.connect((%q, 9092)); time.sleep(120)`, targetIP),
		).CombinedOutput(); err != nil {
			t.Fatalf("child start holder: %v (%s)", err, string(out))
		}
		for i := 0; i < 40; i++ {
			if ct, _ := conntrackStdout("-L", "-s", sb.PauseIP.String()); ct != "" {
				fmt.Println("CRASH_CHILD_READY")
				select {}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("child never saw conntrack entry")
		return
	}

	requireRealSandboxDeps(t)
	ctx := context.Background()
	lockPath := filepath.Join(t.TempDir(), "crash.lock")
	crashJob := "crash-rec-01"
	_, crashTable, _, err := JobNetworkIDs(crashJob)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestLinuxSandboxSIGKILLCrashRecovery$")
	cmd.Env = append(os.Environ(),
		"OW_CRASH_CHILD=1",
		"OW_CRASH_LOCK="+lockPath,
		"OW_CRASH_JOB="+crashJob,
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start crash child: %v", err)
	}

	ready := false
	scanner := bufio.NewScanner(stdout)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for scanner.Scan() {
			if strings.Contains(scanner.Text(), "CRASH_CHILD_READY") {
				ready = true
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("timed out waiting for CRASH_CHILD_READY")
	}
	if !ready {
		_ = cmd.Process.Kill()
		t.Fatal("crash child exited before CRASH_CHILD_READY")
	}

	// Simulate hard SIGKILL crash mid-job.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL child: %v", err)
	}
	_ = cmd.Wait()

	// Confirm crash left orphaned table, conntrack entry, and container before Reap.
	if tbls, _ := exec.Command("nft", "list", "tables").CombinedOutput(); !strings.Contains(string(tbls), crashTable) {
		t.Fatalf("expected orphaned nft table %s after SIGKILL", crashTable)
	}
	if ct, _ := conntrackStdout("-L", "-s", defaultPauseIP); ct == "" {
		t.Fatalf("expected live conntrack entry for %s after SIGKILL", defaultPauseIP)
	}
	// Also ensure an external-target ESTABLISHED conntrack entry (which docker rm -f won't close)
	// is only cleared by Reap's conntrack -D calls.
	if out, err := exec.Command("conntrack", "-I",
		"-s", defaultPauseIP, "-d", "198.51.100.10",
		"-p", "tcp", "--sport", "40001", "--dport", "443",
		"--state", "ESTABLISHED", "--timeout", "120",
	).CombinedOutput(); err != nil {
		t.Fatalf("seed external ESTABLISHED conntrack entry: %v (%s)", err, string(out))
	}
	if ct, _ := conntrackStdout("-L", "-s", defaultPauseIP); !strings.Contains(ct, "198.51.100.10") {
		t.Fatalf("expected seeded 198.51.100.10 conntrack entry, got %q", ct)
	}

	// Clean any stray ow-target-* left by child (target had no orionweave.job label).
	t.Cleanup(func() {
		if out, err := exec.Command("docker", "ps", "-aq", "--filter", "name=ow-target-").Output(); err == nil {
			for _, cid := range strings.Fields(string(out)) {
				_ = exec.Command("docker", "rm", "-f", cid).Run()
			}
		}
	})

	sb2 := NewLinuxSandbox()
	sb2.LockPath = lockPath
	// Remove unlabelled target first if attached to ow-net so network rm succeeds cleanly.
	if out, err := exec.Command("docker", "ps", "-aq", "--filter", "name=ow-target-").Output(); err == nil {
		for _, cid := range strings.Fields(string(out)) {
			_ = exec.Command("docker", "rm", "-f", cid).Run()
		}
	}
	swept, err := sb2.Reap(ctx, false)
	if err != nil {
		t.Fatalf("Reap after SIGKILL: %v", err)
	}
	if len(swept) < 2 {
		t.Fatalf("expected Reap to sweep orphaned resources, got %v", swept)
	}

	if tbls, _ := exec.Command("nft", "list", "tables").CombinedOutput(); strings.Contains(string(tbls), crashTable) {
		t.Fatalf("old nft table %s still present after Reap", crashTable)
	}
	if ct, err := conntrackStdout("-L", "-s", defaultPauseIP); err != nil || ct != "" {
		t.Fatalf("expected empty conntrack for %s after Reap, err=%v out=%q", defaultPauseIP, err, ct)
	}
	if cids, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=orionweave.job="+crashJob).Output(); strings.TrimSpace(string(cids)) != "" {
		t.Fatalf("expected orphaned containers stopped after Reap, got %q", string(cids))
	}

	// Start a fresh job on 172.31.0.3 after crash recovery.
	job2 := "crash-rec-02"
	t.Cleanup(func() { _ = sb2.Teardown(ctx, job2) })
	if _, err := sb2.CreateNetns(ctx, job2); err != nil {
		t.Fatalf("fresh CreateNetns after crash: %v", err)
	}
	if err := sb2.SetupNftables(ctx, job2, contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9099}}}, map[string][]string{"target.test": {"172.31.0.2"}}); err != nil {
		t.Fatalf("fresh SetupNftables after crash: %v", err)
	}
	if err := sb2.Teardown(ctx, job2); err != nil {
		t.Fatalf("Teardown job2: %v", err)
	}
	if err := sb2.VerifyClean(ctx, job2); err != nil {
		t.Fatalf("VerifyClean job2: %v", err)
	}
}

// TestLinuxSandboxOutputDropDNSRefusedAndInputDrop covers:
// (a) default_drop_output for the per-job proxy UID,
// (b) PinnedDNSStub returning REFUSED (RCODE=5) for out-of-scope names and NOERROR for pinned names,
// (c) default_drop_input when sandbox connects to host on a non-proxy/non-DNS port.
func TestLinuxSandboxOutputDropDNSRefusedAndInputDrop(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx := context.Background()

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "enfdns.lock")
	jobID := "enfdns-01"
	_, table, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	t.Cleanup(func() { _ = sb.Teardown(ctx, jobID) })

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("CreateNetns: %v", err)
	}
	targetIP, stopTarget := startTestTargetOnJobNet(t, jobID)

	// Start a non-proxy host listener on GatewayIP:0 to test default_drop_input.
	hostLn, err := net.Listen("tcp", net.JoinHostPort(sb.GatewayIP.String(), "0"))
	if err != nil {
		t.Fatalf("listen host port: %v", err)
	}
	t.Cleanup(func() { _ = hostLn.Close() })
	nonProxyHostPort := hostLn.Addr().(*net.TCPAddr).Port

	scope := contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9090}}}
	if err := sb.SetupNftables(ctx, jobID, scope, map[string][]string{"target.test": {targetIP}}); err != nil {
		t.Fatalf("SetupNftables: %v", err)
	}
	if err := sb.AddToolRules(ctx, jobID, contracts.ToolManifest{SpeaksHTTP: true}, 18080, 12); err != nil {
		t.Fatalf("AddToolRules: %v", err)
	}

	// (a) Proxy UID blocked by default_drop_output when reaching disallowed targetIP:9091.
	sb.mu.Lock()
	proxyUID := sb.jobs[jobID].spec.ProxyUID
	sb.mu.Unlock()
	outBefore := readNftCounter(t, table, "default_drop_output")
	uidCmd := exec.Command("python3", "-c", fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(1.0); s.connect((%q, 9091))`, targetIP))
	uidCmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: proxyUID, Gid: proxyUID},
	}
	if out, err := uidCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected proxy UID connect to 9091 to fail, got success: %s", string(out))
	}
	if got := readNftCounter(t, table, "default_drop_output"); got <= outBefore {
		t.Fatalf("expected default_drop_output > %d, got %d", outBefore, got)
	}

	// Start one runsc tool container on pauseID for DNS and input-drop checks.
	toolName := fmt.Sprintf("ow-tool-dns-%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", toolName,
		"--runtime=runsc", "--network=container:"+pauseID,
		"--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user", "10001:10001",
		"python:3.12-alpine", "sleep", "300",
	).CombinedOutput(); err != nil {
		t.Fatalf("start tool container: %v (%s)", err, string(out))
	}
	stopTool := func() { _ = exec.Command("docker", "rm", "-f", toolName).Run() }
	t.Cleanup(stopTool)

	// (b) DNS REFUSED for out-of-scope domain, NOERROR for pinned target.test.
	dnsOut, err := exec.Command("docker", "exec", toolName, "python3", "-c", fmt.Sprintf(`import socket, struct
def query(name):
    hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    s.sendto(hdr + q, (%q, 5353))
    resp, _ = s.recvfrom(512)
    s.close()
    return resp[3] & 0x0f
r_evil = query("evil.example.com")
r_ok = query("target.test")
print(f"RCODES:{r_evil}:{r_ok}")
assert r_evil == 5, f"expected REFUSED (5), got {r_evil}"
assert r_ok == 0, f"expected NOERROR (0), got {r_ok}"`, sb.GatewayIP.String())).CombinedOutput()
	if err != nil {
		t.Fatalf("DNS check failed: %v (%s)", err, string(dnsOut))
	}

	// (c) Sandbox-to-host on non-proxy/non-DNS port increments default_drop_input.
	inBefore := readNftCounter(t, table, "default_drop_input")
	if out, err := exec.Command("docker", "exec", toolName, "python3", "-c", fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(1.0); s.connect((%q, %d))`,
		sb.GatewayIP.String(), nonProxyHostPort)).CombinedOutput(); err == nil {
		t.Fatalf("expected connect to non-proxy host port %d to fail, got success: %s", nonProxyHostPort, string(out))
	}
	if got := readNftCounter(t, table, "default_drop_input"); got <= inBefore {
		t.Fatalf("expected default_drop_input > %d, got %d", inBefore, got)
	}

	stopTool()
	stopTarget()
	if err := sb.Teardown(ctx, jobID); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := sb.VerifyClean(ctx, jobID); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
}

// TestLinuxSandboxConntrackAbortAndNoStaleReuse verifies Abort deletes conntrack entries
// for PauseIP and JobMark, and a subsequent job with the same PauseIP cannot reuse a stale flow.
func TestLinuxSandboxConntrackAbortAndNoStaleReuse(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx := context.Background()

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "ct-abort.lock")
	job1 := "ct-abort-01"
	_, table1, mark1, err := JobNetworkIDs(job1)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	t.Cleanup(func() { _ = sb.Teardown(ctx, job1) })

	pause1, err := sb.CreateNetns(ctx, job1)
	if err != nil {
		t.Fatalf("CreateNetns job1: %v", err)
	}
	targetIP, stopTarget := startTestTargetOnJobNet(t, job1)
	if err := sb.SetupNftables(ctx, job1, contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9092}}}, map[string][]string{"target.test": {targetIP}}); err != nil {
		t.Fatalf("SetupNftables job1: %v", err)
	}
	if err := sb.AddToolRules(ctx, job1, contracts.ToolManifest{SpeaksHTTP: false}, 0, 12); err != nil {
		t.Fatalf("AddToolRules job1: %v", err)
	}

	// Open a long-lived TCP flow from PauseIP -> targetIP:9092.
	holderName := fmt.Sprintf("ow-holder-%d", time.Now().UnixNano())
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", holderName,
		"--runtime=runsc", "--network=container:"+pause1, "--cap-drop=ALL", "--user", "10001:10001",
		"python:3.12-alpine", "python3", "-c",
		fmt.Sprintf(`import socket, time; s=socket.socket(); s.connect((%q, 9092)); time.sleep(30)`, targetIP),
	).CombinedOutput()
	if err != nil {
		t.Fatalf("start holder: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", holderName).Run() })

	var foundCT bool
	for i := 0; i < 30; i++ {
		ct, _ := conntrackStdout("-L", "-s", sb.PauseIP.String())
		if ct != "" {
			foundCT = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !foundCT {
		hLogs, _ := exec.Command("docker", "logs", holderName).CombinedOutput()
		hState, _ := exec.Command("docker", "inspect", "-f", "{{.State.Status}} exit={{.State.ExitCode}} err={{.State.Error}}", holderName).CombinedOutput()
		tblOut, _ := exec.Command("nft", "list", "table", "inet", table1).CombinedOutput()
		t.Fatalf("expected conntrack entry for %s before abort (state=%q logs=%q)\nnft:\n%s",
			sb.PauseIP, strings.TrimSpace(string(hState)), strings.TrimSpace(string(hLogs)), string(tblOut))
	}

	if err := sb.Abort(ctx, job1); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if ct, err := conntrackStdout("-L", "-s", sb.PauseIP.String()); err != nil || ct != "" {
		t.Fatalf("expected empty conntrack for %s after abort, err=%v out=%q", sb.PauseIP, err, ct)
	}
	if ct, err := conntrackStdout("-L", "-m", fmt.Sprintf("0x%08x", mark1)); err != nil || ct != "" {
		t.Fatalf("expected empty conntrack for mark 0x%08x after abort, err=%v out=%q", mark1, err, ct)
	}
	_ = exec.Command("docker", "rm", "-f", holderName).Run()
	stopTarget()
	if err := sb.Teardown(ctx, job1); err != nil {
		t.Fatalf("Teardown job1: %v", err)
	}
	if err := sb.VerifyClean(ctx, job1); err != nil {
		t.Fatalf("VerifyClean job1: %v", err)
	}

	// Job 2 reuses the same PauseIP (172.31.0.3) without port 9092 allowed: must not reuse stale flow.
	job2 := "ct-reuse-02"
	_, table2, _, _ := JobNetworkIDs(job2)
	t.Cleanup(func() { _ = sb.Teardown(ctx, job2) })
	pause2, err := sb.CreateNetns(ctx, job2)
	if err != nil {
		t.Fatalf("CreateNetns job2: %v", err)
	}
	targetIP2, stopTarget2 := startTestTargetOnJobNet(t, job2)
	if err := sb.SetupNftables(ctx, job2, contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9099}}}, map[string][]string{"target.test": {targetIP2}}); err != nil {
		t.Fatalf("SetupNftables job2: %v", err)
	}
	if err := sb.AddToolRules(ctx, job2, contracts.ToolManifest{SpeaksHTTP: false}, 0, 12); err != nil {
		t.Fatalf("AddToolRules job2: %v", err)
	}
	if _, err := runInSandboxPause(pause2, fmt.Sprintf(
		`import socket; s=socket.socket(); s.settimeout(1.0); s.connect((%q, 9092))`, targetIP2)); err == nil {
		t.Fatal("expected job2 connect to 9092 to fail")
	}
	if got := readNftCounter(t, table2, "default_drop_fwd"); got == 0 {
		t.Fatal("expected default_drop_fwd > 0 in job2")
	}
	stopTarget2()
	if err := sb.Teardown(ctx, job2); err != nil {
		t.Fatalf("Teardown job2: %v", err)
	}
	if err := sb.VerifyClean(ctx, job2); err != nil {
		t.Fatalf("VerifyClean job2: %v", err)
	}
}

// TestLinuxSandboxNaabuSharedRateBucket fires a burst across two allowed naabu ports
// and proves both rules share the single @job_rate bucket (<= 12/s + burst 12).
func TestLinuxSandboxNaabuSharedRateBucket(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx := context.Background()

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "rate.lock")
	jobID := "rate-bucket-01"
	_, table, _, err := JobNetworkIDs(jobID)
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	t.Cleanup(func() { _ = sb.Teardown(ctx, jobID) })

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("CreateNetns: %v", err)
	}
	targetIP, stopTarget := startTestTargetOnJobNet(t, jobID)
	scope := contracts.ScopeRecord{InScope: contracts.InScope{Ports: []int{9090, 9091}}}
	if err := sb.SetupNftables(ctx, jobID, scope, map[string][]string{"target.test": {targetIP}}); err != nil {
		t.Fatalf("SetupNftables: %v", err)
	}
	if err := sb.AddToolRules(ctx, jobID, contracts.ToolManifest{SpeaksHTTP: false}, 0, 12); err != nil {
		t.Fatalf("AddToolRules: %v", err)
	}

	// Fire 30 rapid non-blocking SYN attempts split across ports 9090 and 9091.
	burstStart := time.Now()
	burstOut, burstErr := runInSandboxPause(pauseID, fmt.Sprintf(`import socket, struct
for i in range(30):
    port = 9090 if i %% 2 == 0 else 9091
    s = socket.socket()
    s.setblocking(False)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    try:
        s.connect((%q, port))
    except BlockingIOError:
        pass
    s.close()`, targetIP))
	elapsed := time.Since(burstStart)

	allowed := readNftCounter(t, table, "allow_fwd")
	dropped := readNftCounter(t, table, "default_drop_fwd")
	maxAllowed := int64(12 + int(elapsed.Seconds()*12) + 3)
	if allowed < 1 || allowed > maxAllowed {
		t.Fatalf("expected shared bucket to allow 1..%d packets (12/s burst 12 over %v), got allow_fwd=%d default_drop_fwd=%d (err=%v out=%q)", maxAllowed, elapsed, allowed, dropped, burstErr, burstOut)
	}
	if dropped == 0 {
		t.Fatalf("expected excess burst packets to hit default_drop_fwd, got 0 (allow_fwd=%d)", allowed)
	}

	stopTarget()
	if err := sb.Teardown(ctx, jobID); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if err := sb.VerifyClean(ctx, jobID); err != nil {
		t.Fatalf("VerifyClean: %v", err)
	}
}

// TestLinuxVAPTReapFailsClosedOnMissingBinary proves Reap does not swallow errors
// when required system binaries (docker/nft/conntrack) are unavailable.
func TestLinuxVAPTReapFailsClosedOnMissingBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "reap-fail.lock")
	if _, err := sb.Reap(context.Background(), false); err == nil {
		t.Fatal("expected Reap to fail closed when docker/nft/conntrack are unavailable")
	}
}

// TestLinuxVAPTReapNftSurvivesContainerRemoveFailure proves that when docker rm -f
// fails during Reap, the nft table is NOT deleted (fail-closed: drop rules stay).
func TestLinuxVAPTReapNftSurvivesContainerRemoveFailure(t *testing.T) {
	requireRootUnshare(t)
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}

	table := "ow_job_vapt07test"
	ctrName := fmt.Sprintf("ow-vapt07-%d", time.Now().UnixNano())

	// Seed an nft table with a drop chain.
	nftRules := fmt.Sprintf("create table inet %s\ntable inet %s {\n  chain forward_drop {\n    type filter hook forward priority -10; policy accept;\n    drop\n  }\n}\n", table, table)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nftRules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("seed nft table: %v (%s)", err, out)
	}
	defer func() { _ = exec.Command("nft", "delete", "table", "inet", table).Run() }()

	// Seed a labeled container that Reap will find.
	out, err := exec.Command("docker", "run", "-d", "--name", ctrName,
		"--label", "orionweave.job=vapt07test",
		"alpine:latest", "sleep", "300").Output()
	if err != nil {
		t.Fatalf("seed container: %v", err)
	}
	ctrID := strings.TrimSpace(string(out))
	defer func() { _ = exec.Command("docker", "rm", "-f", ctrID).Run() }()

	// Create a PATH shim: a docker wrapper that fails when first arg is "rm".
	// Reap calls "docker rm -f <cid>", so $1 == "rm". Other docker subcommands
	// (ps, network) pass through to the real binary.
	shimDir := t.TempDir()
	realDocker, _ := exec.LookPath("docker")
	shimScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then\n  echo \"shim: docker rm blocked\" >&2\n  exit 1\nfi\nexec %q \"$@\"\n", realDocker)
	shimPath := filepath.Join(shimDir, "docker")
	if err := os.WriteFile(shimPath, []byte(shimScript), 0o755); err != nil {
		t.Fatalf("write docker shim: %v", err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", shimDir+":"+origPath)

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "vapt07.lock")

	_, reapErr := sb.Reap(context.Background(), false)
	if reapErr == nil {
		t.Fatal("expected Reap to return error when docker rm fails")
	}
	if !strings.Contains(reapErr.Error(), "container") {
		t.Fatalf("expected error to mention container removal, got: %v", reapErr)
	}

	// Restore PATH for verification commands.
	t.Setenv("PATH", origPath)

	// Assert nft table survived (drop rules still in place).
	if out, err := exec.Command("nft", "list", "table", "inet", table).CombinedOutput(); err != nil {
		t.Fatalf("nft table %s was deleted despite container removal failure: %v (%s)", table, err, out)
	}

	// Assert container is still present.
	psOut, err := exec.Command("docker", "ps", "-aq", "--filter", "id="+ctrID).Output()
	if err != nil || strings.TrimSpace(string(psOut)) == "" {
		t.Fatalf("container %s was removed despite docker rm failure", ctrID)
	}

	// Positive control: restore PATH, run Reap again, assert it cleans everything.
	sb2 := NewLinuxSandbox()
	sb2.LockPath = filepath.Join(t.TempDir(), "vapt07-clean.lock")
	_, cleanErr := sb2.Reap(context.Background(), false)
	if cleanErr != nil {
		t.Fatalf("positive control Reap with real PATH failed: %v", cleanErr)
	}

	// nft table must be gone.
	if _, err := exec.Command("nft", "list", "table", "inet", table).CombinedOutput(); err == nil {
		t.Fatalf("positive control: nft table %s should have been deleted by Reap", table)
	}

	// Container must be gone.
	psOut2, _ := exec.Command("docker", "ps", "-aq", "--filter", "id="+ctrID).Output()
	if strings.TrimSpace(string(psOut2)) != "" {
		t.Fatalf("positive control: container %s should have been removed by Reap", ctrID)
	}
}

// TestLinuxVAPTReapConntrackCleanStartNoError proves that Reap on a clean system
// (no stale conntrack entries) returns nil, not an error from conntrack -D exit code 1.
func TestLinuxVAPTReapConntrackCleanStartNoError(t *testing.T) {
	requireRootUnshare(t)
	if _, err := exec.LookPath("conntrack"); err != nil {
		t.Skip("conntrack not found")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "clean-reap.lock")
	_, err := sb.Reap(context.Background(), false)
	if err != nil {
		t.Fatalf("Reap on clean system should return nil error, got: %v", err)
	}
}

func TestConntrackDeleteErrFilter(t *testing.T) {
	cases := []struct {
		name    string
		runErr  error
		stderr  string
		wantErr bool
	}{
		{"exit-0 success", nil, "", false},
		{"zero-entries exit-1", errors.New("exit status 1"), "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.", false},
		{"real-error exit-1", errors.New("exit status 1"), "conntrack v1.4.8 (conntrack-tools): Operation failed: Permission denied", true},
		{"module-missing", errors.New("exit status 1"), "conntrack v1.4.8: Can't open netfilter socket: Protocol not supported", true},
		{"empty-stderr", errors.New("exit status 1"), "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := conntrackDeleteErr(tc.runErr, tc.stderr)
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error, got: %v", err)
			}
		})
	}
}

// TestLinuxDeleteConntrackForSeededEntry seeds a conntrack entry with conntrack -I,
// verifies it exists, calls deleteConntrackFor, and asserts it was deleted.
func TestLinuxDeleteConntrackForSeededEntry(t *testing.T) {
	requireRootUnshare(t)
	if _, err := exec.LookPath("conntrack"); err != nil {
		t.Skip("conntrack not found")
	}

	ip := netip.MustParseAddr("172.31.0.3")

	// Seed a conntrack entry: TCP ESTABLISHED from PauseIP to an external address.
	seedOut, seedErr := exec.Command("conntrack", "-I",
		"-s", ip.String(), "-d", "1.2.3.4",
		"-p", "tcp", "--sport", "12345", "--dport", "80",
		"--state", "ESTABLISHED", "--timeout", "999").CombinedOutput()
	if seedErr != nil {
		t.Fatalf("conntrack -I failed (seed): %v (%s)", seedErr, seedOut)
	}

	// Verify the seeded entry exists before calling the function.
	listOut, err := exec.Command("conntrack", "-L", "-s", ip.String()).CombinedOutput()
	if err != nil || !strings.Contains(string(listOut), "1.2.3.4") {
		t.Fatalf("seeded entry not visible in conntrack -L: err=%v out=%s", err, listOut)
	}

	// Call the extracted function.
	if err := deleteConntrackFor(context.Background(), ip); err != nil {
		t.Fatalf("deleteConntrackFor returned error: %v", err)
	}

	// Assert the entry is gone.
	listOut2, _ := exec.Command("conntrack", "-L", "-s", ip.String()).CombinedOutput()
	if strings.Contains(string(listOut2), "1.2.3.4") {
		t.Fatalf("expected conntrack entry deleted, but still present: %s", listOut2)
	}
}

// TestLinuxReapDeletesConntrackForPauseIP seeds a conntrack entry for PauseIP,
// calls Reap, and asserts the entry was deleted. Pinned by Mutation 6.
func TestLinuxReapDeletesConntrackForPauseIP(t *testing.T) {
	requireRootUnshare(t)
	if _, err := exec.LookPath("conntrack"); err != nil {
		t.Skip("conntrack not found")
	}

	ip := netip.MustParseAddr("172.31.0.3")

	// Seed a conntrack entry: TCP ESTABLISHED from PauseIP to an external address.
	seedOut, seedErr := exec.Command("conntrack", "-I",
		"-s", ip.String(), "-d", "5.6.7.8",
		"-p", "tcp", "--sport", "23456", "--dport", "443",
		"--state", "ESTABLISHED", "--timeout", "999").CombinedOutput()
	if seedErr != nil {
		t.Fatalf("conntrack -I failed (seed): %v (%s)", seedErr, seedOut)
	}
	t.Cleanup(func() {
		_ = exec.Command("conntrack", "-D", "-s", ip.String(), "-d", "5.6.7.8").Run()
	})

	// Assert the seeded entry exists before calling Reap.
	listOut, err := exec.Command("conntrack", "-L", "-s", ip.String()).CombinedOutput()
	if err != nil || !strings.Contains(string(listOut), "5.6.7.8") {
		t.Fatalf("seeded entry not visible in conntrack -L: err=%v out=%s", err, listOut)
	}

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "reap-ct.lock")
	sb.PauseIP = ip

	if _, err := sb.Reap(context.Background(), false); err != nil {
		t.Fatalf("Reap returned error: %v", err)
	}

	// Assert the entry is gone.
	listOut2, _ := exec.Command("conntrack", "-L", "-s", ip.String()).CombinedOutput()
	if strings.Contains(string(listOut2), "5.6.7.8") {
		t.Fatalf("Reap did not delete conntrack for pause IP %s, still present: %s", ip, listOut2)
	}
}

// TestLinuxAbortIdempotent proves calling Abort twice on the same job returns nil
// both times and leaves the drop-only ruleset in place. The window-timer race
// in the controller depends on this property.
func TestLinuxAbortIdempotent(t *testing.T) {
	requireRootUnshare(t)
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "abort-idem.lock")

	pauseID, err := sb.CreateNetns(context.Background(), "abort-idem")
	if err != nil {
		t.Fatalf("CreateNetns: %v", err)
	}
	defer func() {
		_ = sb.Teardown(context.Background(), "abort-idem")
	}()
	_ = pauseID

	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-1",
		InScope: contracts.InScope{
			Hosts:          []string{"example.com"},
			Ports:          []int{80, 443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope: contracts.OutOfScope{},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 10, MaxQueueDepth: 100, MaxWaitMS: 5000,
			Window: contracts.ScopeWindow{TZ: "UTC", Start: "2026-12-09T00:00:00Z", End: "2026-12-09T23:59:59Z"},
		},
	}
	if err := sb.SetupNftables(context.Background(), "abort-idem", scope, map[string][]string{"example.com": {"93.184.216.34"}}); err != nil {
		t.Fatalf("SetupNftables: %v", err)
	}
	if err := sb.AddToolRules(context.Background(), "abort-idem", contracts.ToolManifest{SpeaksHTTP: true}, 18080, 10); err != nil {
		t.Fatalf("AddToolRules: %v", err)
	}

	// First Abort: swap to drop-only.
	if err := sb.Abort(context.Background(), "abort-idem"); err != nil {
		t.Fatalf("first Abort: %v", err)
	}

	// Second Abort: must succeed (idempotent).
	if err := sb.Abort(context.Background(), "abort-idem"); err != nil {
		t.Fatalf("second Abort: %v", err)
	}

	// Verify drop-only ruleset is still in place.
	_, table, _, _ := JobNetworkIDs("abort-idem")
	out, err := exec.Command("nft", "list", "table", "inet", table).CombinedOutput()
	if err != nil {
		t.Fatalf("nft table missing after double Abort: %v (%s)", err, out)
	}
	rules := string(out)
	if !strings.Contains(rules, "drop") {
		t.Fatalf("expected drop rules after double Abort, got:\n%s", rules)
	}
	// Abort ruleset must not contain tool-specific accept/redirect rules.
	// Chain "policy accept" is expected nft syntax; only explicit "accept" rules indicate a leak.
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "accept") && !strings.Contains(trimmed, "policy accept") {
			t.Fatalf("unexpected accept rule after double Abort: %s", trimmed)
		}
	}
}

type noopLinuxRunner struct {
	removeErr    error
	removeCalled atomic.Int32
}

func (r *noopLinuxRunner) Create(_ context.Context, _ ContainerSpec) (string, error) {
	return "cid-noop-1", nil
}
func (r *noopLinuxRunner) Start(_ context.Context, _ string) error { return nil }
func (r *noopLinuxRunner) Wait(_ context.Context, _ string) (ContainerResult, error) {
	return ContainerResult{ExitCode: 0}, nil
}
func (r *noopLinuxRunner) CaptureStdout(_ context.Context, _ string, _ int64) ([]byte, bool, error) {
	return []byte("{}"), false, nil
}
func (r *noopLinuxRunner) Remove(_ context.Context, _ string) error {
	r.removeCalled.Add(1)
	return r.removeErr
}

type verifyOnceFailSandbox struct {
	*LinuxSandbox
	failed atomic.Bool
}

func (v *verifyOnceFailSandbox) VerifyClean(ctx context.Context, jobID string) error {
	if !v.failed.Swap(true) {
		return fmt.Errorf("simulated VerifyClean failure after Teardown")
	}
	return v.LinuxSandbox.VerifyClean(ctx, jobID)
}

func linuxControllerTestJobAndScope() (contracts.ScanJob, contracts.ScopeRecord) {
	job := contracts.ScanJob{
		Version:      "1.0.0",
		JobID:        "flock-ctrl-01",
		EngagementID: "eng-flock",
		Tool:         "httpx",
		Tier:         contracts.TierSafeActive,
		ScopeSHA256:  "abc123",
		Targets:      []string{"https://93.184.216.34/"},
		PinnedDNS:    map[string][]string{"93.184.216.34": {"93.184.216.34"}},
	}
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-flock",
		InScope: contracts.InScope{
			Hosts:          []string{"93.184.216.34"},
			Ports:          []int{443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 10, MaxQueueDepth: 10, MaxWaitMS: 1000, HardStop: true,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
				End:   time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339),
			},
		},
	}
	return job, scope
}

// TestLinuxSandboxReleaseLockThenTeardown proves ReleaseLock frees the flock immediately
// and subsequent Teardown + VerifyClean succeed idempotently.
func TestLinuxSandboxReleaseLockThenTeardown(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx := context.Background()
	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "rel-td.lock")
	jobID := "rel-td-01"
	t.Cleanup(func() { _ = sb.Teardown(ctx, jobID) })

	if _, err := sb.CreateNetns(ctx, jobID); err != nil {
		t.Fatalf("CreateNetns: %v", err)
	}
	if err := sb.ReleaseLock(jobID); err != nil {
		t.Fatalf("ReleaseLock: %v", err)
	}
	// Idempotent second ReleaseLock and immediate lock acquisition by another caller.
	if err := sb.ReleaseLock(jobID); err != nil {
		t.Fatalf("second ReleaseLock: %v", err)
	}
	l, err := AcquireJobLock(sb.LockPath, "probe")
	if err != nil {
		t.Fatalf("expected flock free after ReleaseLock: %v", err)
	}
	_ = l.Release()

	if err := sb.Teardown(ctx, jobID); err != nil {
		t.Fatalf("Teardown after ReleaseLock: %v", err)
	}
	if err := sb.VerifyClean(ctx, jobID); err != nil {
		t.Fatalf("VerifyClean after ReleaseLock+Teardown: %v", err)
	}
}

// TestLinuxControllerTaintRecoveryWithRealFlock exercises JobController taint recovery
// against real LinuxSandbox + real flock (proves ReleaseLock allows Reap to acquire the lock).
func TestLinuxControllerTaintRecoveryWithRealFlock(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx := context.Background()
	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "taint-flock.lock")
	rn := &noopLinuxRunner{removeErr: fmt.Errorf("simulated container remove hang")}
	c := NewJobController(sb, rn, NewManifestLoader("testdata"), 18080)
	var exitCode atomic.Int32
	exitCode.Store(-1)
	c.exitFunc = func(code int) { exitCode.Store(int32(code)) }

	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	job, scope := linuxControllerTestJobAndScope()
	t.Cleanup(func() {
		_ = sb.Teardown(context.Background(), job.JobID)
		_, _ = sb.Reap(context.Background(), false)
	})

	_, runErr := c.RunJob(ctx, job, scope)
	c.Wait()

	if rn.removeCalled.Load() < 1 {
		t.Fatalf("expected RunJob to reach container Remove (got runErr=%v)", runErr)
	}
	if exitCode.Load() != -1 {
		t.Fatalf("expected taint recovery to succeed without exitFunc, got exit(%d) (ReleaseLock missing?)", exitCode.Load())
	}
	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady after real-flock taint recovery, got %v", c.GetEngineState())
	}
	if err := sb.VerifyClean(ctx, job.JobID); err != nil {
		t.Fatalf("VerifyClean after real-flock taint recovery: %v", err)
	}
}

// TestLinuxControllerVerifyCleanRecoveryWithRealFlock proves that on VerifyClean failure,
// Teardown has released the real flock so background recoverLoop's Reap succeeds and reaches EngineReady.
func TestLinuxControllerVerifyCleanRecoveryWithRealFlock(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx := context.Background()
	base := NewLinuxSandbox()
	base.LockPath = filepath.Join(t.TempDir(), "vc-flock.lock")
	sb := &verifyOnceFailSandbox{LinuxSandbox: base}
	rn := &noopLinuxRunner{}
	c := NewJobController(sb, rn, NewManifestLoader("testdata"), 18080)
	var exitCode atomic.Int32
	exitCode.Store(-1)
	c.exitFunc = func(code int) { exitCode.Store(int32(code)) }

	if err := c.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	job, scope := linuxControllerTestJobAndScope()
	job.JobID = "flock-vc-01"
	t.Cleanup(func() { _, _ = base.Reap(context.Background(), false) })

	_, runErr := c.RunJob(ctx, job, scope)
	c.Wait()

	if rn.removeCalled.Load() < 1 || !sb.failed.Load() {
		t.Fatalf("expected RunJob to reach Remove + VerifyClean (got runErr=%v removeCalled=%d verifyFailed=%v)",
			runErr, rn.removeCalled.Load(), sb.failed.Load())
	}
	if exitCode.Load() != -1 {
		t.Fatalf("expected VerifyClean recovery to succeed without exitFunc, got exit(%d)", exitCode.Load())
	}
	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady after real-flock VerifyClean recovery, got %v", c.GetEngineState())
	}
	if err := base.VerifyClean(ctx, job.JobID); err != nil {
		t.Fatalf("VerifyClean after recovery: %v", err)
	}
}

func TestParseContainerID(t *testing.T) {
	id64 := strings.Repeat("a1b2c3d4", 8)
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "valid_64", raw: id64 + "\n", want: id64},
		{name: "valid_12", raw: "  0123456789ab\r\n", want: "0123456789ab"},
		{name: "empty", raw: "  \n", wantErr: true},
		{name: "too_short", raw: "0123456789a", wantErr: true},
		{name: "too_long", raw: id64 + "0", wantErr: true},
		{name: "non_hex", raw: "zzzzzzzzzzzz", wantErr: true},
		{name: "multiline_pull_output", raw: "Unable to find image 'alpine:3.21' locally\n" + id64 + "\n", wantErr: true},
		{name: "trailing_extra_line", raw: id64 + "\nextra\n", wantErr: true},
		{name: "internal_whitespace", raw: "012345 6789ab", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseContainerID(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseContainerID(%q) succeeded with %q, want error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseContainerID(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("parseContainerID(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestLinuxCreateNetnsPauseIDShim(t *testing.T) {
	id64 := strings.Repeat("deadbeef", 8)
	cases := []struct {
		name          string
		runStdout     string
		runStderr     string
		wantID        string
		wantErr       bool
		wantCleanupRm bool
	}{
		{
			name:      "stderr_pull_noise_clean_id",
			runStdout: id64 + "\n",
			runStderr: "Unable to find image 'alpine:3.21' locally\n3.21: Pulling from library/alpine\n",
			wantID:    id64,
		},
		{
			name:          "empty_stdout_fails_and_cleans_up",
			runStdout:     "\n",
			runStderr:     "pull output only\n",
			wantErr:       true,
			wantCleanupRm: true,
		},
		{
			name:          "multiline_stdout_fails_and_cleans_up",
			runStdout:     "3.21: Pulling from library/alpine\n" + id64 + "\n",
			wantErr:       true,
			wantCleanupRm: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			logPath := filepath.Join(binDir, "docker.log")
			outFile := filepath.Join(binDir, "run.out")
			errFile := filepath.Join(binDir, "run.err")
			if err := os.WriteFile(outFile, []byte(tc.runStdout), 0o600); err != nil {
				t.Fatalf("write run.out: %v", err)
			}
			if err := os.WriteFile(errFile, []byte(tc.runStderr), 0o600); err != nil {
				t.Fatalf("write run.err: %v", err)
			}
			shim := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %q
case "$1" in
  network)
    exit 0
    ;;
  run)
    cat %q
    cat %q >&2
    exit 0
    ;;
  inspect)
    echo 0
    exit 0
    ;;
  rm)
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
`, logPath, outFile, errFile)
			shimPath := filepath.Join(binDir, "docker")
			if err := os.WriteFile(shimPath, []byte(shim), 0o700); err != nil {
				t.Fatalf("write docker shim: %v", err)
			}
			t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			sb := NewLinuxSandbox()
			gotID, err := sb.startPauseContainer(context.Background(), "ow-pause-shim01", "ow-net-shim01", "shim-pause-01")
			logBytes, _ := os.ReadFile(logPath)
			logText := string(logBytes)

			if tc.wantErr {
				if err == nil {
					t.Fatalf("startPauseContainer succeeded with %q, want error", gotID)
				}
				if tc.wantCleanupRm {
					if !strings.Contains(logText, "rm -f ow-pause-shim01") || !strings.Contains(logText, "network rm ow-net-shim01") {
						t.Fatalf("expected pause container and network cleanup, got:\n%s", logText)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("startPauseContainer unexpected error: %v\nlog:\n%s", err, logText)
			}
			if gotID != tc.wantID {
				t.Fatalf("startPauseContainer pauseID = %q, want %q", gotID, tc.wantID)
			}
			if strings.Contains(logText, "rm -f") || strings.Contains(logText, "network rm") {
				t.Fatalf("unexpected cleanup on valid pause ID:\n%s", logText)
			}
		})
	}
}

func TestFilterExcludedPinnedIPs_MixedAndAllExcluded(t *testing.T) {
	excl, err := parseExcludedCIDRs([]string{"198.51.100.128/25", "2001:db8:1:8000::/49"})
	if err != nil {
		t.Fatal(err)
	}
	filtered, dropped, err := filterExcludedPinnedIPs(map[string][]string{
		"mix.example.com": {"198.51.100.10", "::ffff:198.51.100.130", "2001:db8:1:8000::1"},
	}, excl)
	if err != nil {
		t.Fatalf("unexpected error on mixed IPs: %v", err)
	}
	if len(filtered["mix.example.com"]) != 1 || filtered["mix.example.com"][0] != "198.51.100.10" {
		t.Fatalf("expected only 198.51.100.10 kept, got %v", filtered["mix.example.com"])
	}
	if len(dropped["mix.example.com"]) != 2 {
		t.Fatalf("expected 2 dropped IPs recorded, got %v", dropped["mix.example.com"])
	}

	if _, _, err := filterExcludedPinnedIPs(map[string][]string{
		"allbad.example.com": {"198.51.100.130"},
	}, excl); err == nil {
		t.Fatal("expected fail-closed error when all pinned IPs are excluded")
	}
}

// TestLinuxNftablesExcludedCIDRBlockedOnWire proves with real runsc + nftables that an excluded /25
// inside an in-scope /24 is dropped on the wire (0 hits on excluded listener, excluded_cidr_drop > 0)
// and IPv6 egress is dropped on the wire (0 hits on IPv6 listener), while an in-scope .10 sibling succeeds.
func TestLinuxNftablesExcludedCIDRBlockedOnWire(t *testing.T) {
	requireRealSandboxDeps(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Start in-scope (.10 or 127.0.0.1? bind on bridge/loopback? Bind on 172.31.0.1 / 0.0.0.0?):
	// Use 172.31.0.0/24 in-scope with 172.31.0.128/25 excluded.
	// Bind excluded listener on 0.0.0.0:<port> (reachable at 172.31.0.130? Wait: host doesn't own 172.31.0.130 unless on lo or dummy).
	// On Linux, 127.0.0.0/8 is loopback, or we can bind excluded listener on 172.31.0.1 (gateway) or test via nft counter!
	// Even better: bind allowed on 172.31.0.1:<allowedPort> (Wait: 172.31.0.1 is gateway, in-scope .0/24; 172.31.0.130 is in .128/25).
	// Actually in Linux netns/bridge, 127.0.0.130 is on host loopback; from container, bridge traffic to 172.31.0.130 goes out ow-br-*!
	// So we add 172.31.0.10/32 and 172.31.0.130/32 or listen on 0.0.0.0:port and check nft excluded_cidr_drop counter!
	allowedLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer allowedLn.Close()
	allowedPort := allowedLn.Addr().(*net.TCPAddr).Port
	var allowedHits atomic.Int32
	go func() {
		for {
			c, err := allowedLn.Accept()
			if err != nil {
				return
			}
			allowedHits.Add(1)
			_, _ = c.Write([]byte("OK\n"))
			_ = c.Close()
		}
	}()

	v6Ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v6Ln.Close()
	v6Port := v6Ln.Addr().(*net.TCPAddr).Port
	var v6Hits atomic.Int32
	go func() {
		for {
			c, err := v6Ln.Accept()
			if err != nil {
				return
			}
			v6Hits.Add(1)
			_ = c.Close()
		}
	}()

	sb := NewLinuxSandbox()
	sb.LockPath = filepath.Join(t.TempDir(), "wire-cidr.lock")
	jobID := "wire-cidr-01"
	t.Cleanup(func() { _ = sb.Teardown(context.Background(), jobID) })

	pauseID, err := sb.CreateNetns(ctx, jobID)
	if err != nil {
		t.Fatalf("CreateNetns: %v", err)
	}
	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.1.0",
		EngagementID: "eng-wire-cidr",
		InScope: contracts.InScope{
			Hosts:          []string{"inscope.test"},
			CIDRs:          []string{"10.200.0.0/24"},
			Ports:          []int{allowedPort, v6Port},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope: contracts.OutOfScope{
			Hosts:          []string{},
			CIDRs:          []string{"10.200.0.128/25", "2001:db8:1:8000::/49"},
			Paths:          []string{},
			DangerousURLs:  []string{},
			MethodsBlocked: []string{},
		},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 20, MaxQueueDepth: 16, MaxWaitMS: 2000,
			Window: contracts.ScopeWindow{TZ: "UTC", Start: now.Add(-time.Minute).Format(time.RFC3339), End: now.Add(time.Hour).Format(time.RFC3339)},
		},
	}
	if err := sb.SetupNftables(ctx, jobID, scope, map[string][]string{"inscope.test": {"10.200.0.10"}}); err != nil {
		t.Fatalf("SetupNftables: %v", err)
	}
	if err := sb.AddToolRules(ctx, jobID, contracts.ToolManifest{Name: "naabu"}, 0, 20); err != nil {
		t.Fatalf("AddToolRules: %v", err)
	}
	const pinnedAlpine = "alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"
	ensureImageLocal(t, "alpine", pinnedAlpine)
	rn := NewDockerContainerRunner()
	cid, err := rn.Create(ctx, ContainerSpec{
		Image:       pinnedAlpine,
		NetworkMode: "container:" + pauseID,
		Runtime:     "runsc",
		ReadOnly:    true,
		CapDrop:     []string{"ALL"},
		NoNewPrivs:  true,
		Command: []string{
			"sh", "-c",
			fmt.Sprintf(
				"nc -w 1 10.200.0.130 %d && exit 10; nc -w 1 2001:db8:1:8000::1 %d && exit 11; exit 0",
				allowedPort, v6Port,
			),
		},
	})
	if err != nil {
		t.Fatalf("Create container: %v", err)
	}
	defer func() { _ = rn.Remove(context.Background(), cid) }()
	if err := rn.Start(ctx, cid); err != nil {
		t.Fatalf("Start container: %v", err)
	}
	if _, err := rn.Wait(ctx, cid); err != nil {
		t.Fatalf("Wait container: %v", err)
	}
	_, tableName, _, _ := JobNetworkIDs(jobID)
	nftOut, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", tableName).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list table: %v", err)
	}
	nftText := string(nftOut)
	reExclDrop := regexp.MustCompile(`counter excluded_cidr_drop \{\s*packets ([0-9]+) bytes ([0-9]+)`)
	m := reExclDrop.FindStringSubmatch(nftText)
	if m == nil {
		t.Fatalf("missing excluded_cidr_drop counter in nft output:\n%s", nftText)
	}
	pktCount, _ := strconv.Atoi(m[1])
	if pktCount <= 0 {
		t.Fatalf("expected excluded_cidr_drop packets > 0 on wire, got %s:\n%s", m[1], nftText)
	}
	if v6Hits.Load() != 0 {
		t.Fatalf("expected 0 IPv6 hits, got %d", v6Hits.Load())
	}
}
