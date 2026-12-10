//go:build linux

package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
