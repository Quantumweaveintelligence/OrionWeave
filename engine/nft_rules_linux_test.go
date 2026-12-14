//go:build linux

package engine

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestNftRulesSyntaxCheckWithNft validates every rendered ruleset against real `nft -c -f -`.
func TestNftRulesSyntaxCheckWithNft(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (nft -c initializes netlink cache)")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft binary not found")
	}
	httpxRules, err := RenderSetupRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset(httpx): %v", err)
	}
	naabuRules, err := RenderSetupRuleset(testNaabuSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset(naabu): %v", err)
	}
	abortRules, err := RenderAbortRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderAbortRuleset: %v", err)
	}
	intelRules, err := RenderIntelRuleset(
		testNaabuSpec(t),
		[]netip.Addr{netip.MustParseAddr("104.21.48.1")},
		[]netip.Addr{netip.MustParseAddr("93.184.216.34")},
	)
	if err != nil {
		t.Fatalf("RenderIntelRuleset: %v", err)
	}

	for name, rules := range map[string]string{
		"httpx_setup": httpxRules,
		"naabu_setup": naabuRules,
		"abort":       abortRules,
		"intel":       intelRules,
	} {
		cmd := exec.Command("nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -c -f - failed for %s: %v\n%s", name, err, string(out))
		}
	}
}
