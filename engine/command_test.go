package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

func naabuManifest() contracts.ToolManifest {
	return contracts.ToolManifest{
		Name:            "naabu",
		CommandTemplate: []string{"naabu", "-scan-type", "connect", "-Pn", "-silent", "-json", "-rate", "{{rate}}", "-p", "{{ports}}", "{{targets}}"},
	}
}

func TestBuildArgvValid(t *testing.T) {
	m := naabuManifest()
	targets := []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	ports := []uint16{80, 443}

	argv, err := BuildArgv(m, targets, ports, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-scan-type connect") {
		t.Error("missing -scan-type connect")
	}
	if !strings.Contains(joined, "-rate 100") {
		t.Error("missing -rate 100")
	}
	if !strings.Contains(joined, "-p 80,443") {
		t.Error("missing -p 80,443")
	}
	if !strings.Contains(joined, "-- 93.184.216.34") {
		t.Errorf("missing -- before target, got: %s", joined)
	}
}

func TestHostnameRejected(t *testing.T) {
	_, err := ParseTargets([]string{"example.com"})
	if err == nil {
		t.Fatal("expected error for hostname target")
	}
	if !strings.Contains(err.Error(), "not a valid IP address") {
		t.Errorf("wrong error: %v", err)
	}
}

func TestHostileTargetRejected(t *testing.T) {
	_, err := ParseTargets([]string{"1.2.3.4 -o /etc/x"})
	if err == nil {
		t.Fatal("expected error for hostile target with embedded flag")
	}
	if !strings.Contains(err.Error(), "whitespace") {
		t.Errorf("wrong error: %v", err)
	}
}

func TestForbiddenFlagsRejected(t *testing.T) {
	cases := []string{"-o", "--output", "-list", "-config", "-proxy", "-http-proxy", "-resume"}
	for _, flag := range cases {
		m := contracts.ToolManifest{
			CommandTemplate: []string{"tool", flag, "/tmp/out"},
		}
		_, err := BuildArgv(m, nil, nil, 10)
		if err == nil {
			t.Errorf("expected error for forbidden flag %q", flag)
		}
	}
}

func TestDoubleDashInserted(t *testing.T) {
	m := naabuManifest()
	targets := []netip.Addr{netip.MustParseAddr("10.0.0.1")}
	argv, err := BuildArgv(m, targets, []uint16{80}, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i, a := range argv {
		if a == "--" {
			if i+1 < len(argv) && argv[i+1] == "10.0.0.1" {
				found = true
			}
			break
		}
	}
	if !found {
		t.Errorf("-- not found before targets in %v", argv)
	}
}

func TestNoShellMetachars(t *testing.T) {
	hostiles := []string{
		"1.2.3.4;rm -rf /",
		"1.2.3.4|cat /etc/passwd",
		"$(whoami)",
		"`id`",
		"1.2.3.4&",
		"1.2.3.4>out",
	}
	for _, h := range hostiles {
		_, err := ParseTargets([]string{h})
		if err == nil {
			t.Errorf("expected error for hostile target %q", h)
		}
	}
}

func TestParseTargetsValid(t *testing.T) {
	addrs, err := ParseTargets([]string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946", "  10.0.0.1  "})
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 3 {
		t.Fatalf("expected 3 addresses, got %d", len(addrs))
	}
}

func TestParseTargetsEmptySkipped(t *testing.T) {
	addrs, err := ParseTargets([]string{"10.0.0.1", "", "  "})
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("expected 1 address, got %d", len(addrs))
	}
}

func TestUnknownSlotRejected(t *testing.T) {
	m := contracts.ToolManifest{
		CommandTemplate: []string{"tool", "{{unknown}}"},
	}
	_, err := BuildArgv(m, nil, nil, 10)
	if err == nil {
		t.Fatal("expected error for unknown template slot")
	}
}

func TestAllToolManifestsPassBuildArgv(t *testing.T) {
	toolsDir := filepath.Join("..", "tools")
	entries, err := os.ReadDir(toolsDir)
	if err != nil {
		t.Fatalf("read tools dir: %v", err)
	}

	loader := NewManifestLoader(toolsDir)
	targets := []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	ports := []uint16{80, 443}
	checked := 0

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		manifestPath := filepath.Join(toolsDir, entry.Name(), "manifest.yaml")
		if _, err := os.Stat(manifestPath); err != nil {
			continue
		}
		t.Run(entry.Name(), func(t *testing.T) {
			m, err := loader.Load(entry.Name())
			if err != nil {
				t.Fatalf("load manifest %s: %v", entry.Name(), err)
			}
			argv, err := BuildArgv(m, targets, ports, 10)
			if err != nil {
				t.Fatalf("BuildArgv failed for %s: %v", entry.Name(), err)
			}
			if len(argv) == 0 {
				t.Fatalf("BuildArgv returned empty argv for %s", entry.Name())
			}
		})
		checked++
	}

	if checked == 0 {
		t.Fatal("no tool manifests found in tools/")
	}
}
