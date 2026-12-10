//go:build linux

package engine

import (
	"os"
	"os/exec"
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
