package engine

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update-golden", false, "update nftables golden files")

func testHttpxSpec(t *testing.T) NftRuleSpec {
	t.Helper()
	bridge, table, mark, err := JobNetworkIDs("job-phase2-test-001")
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	return NftRuleSpec{
		JobID:      "job-phase2-test-001",
		BridgeName: bridge,
		TableName:  table,
		PauseIP:    netip.MustParseAddr("172.31.0.3"),
		GatewayIP:  netip.MustParseAddr("172.31.0.1"),
		ProxyPort:  18080,
		ProxyUID:   10080,
		JobMark:    mark,
		DNSStubIP:  netip.MustParseAddr("172.31.0.1"),
		DNSStubPort: 5353,
		AllowedDests: []AllowedDest{
			{IP: netip.MustParseAddr("93.184.216.34"), Ports: []int{8443, 443, 80}},
		},
		SpeaksHTTP:          true,
		NeedsTLSPassthrough: false,
		RateLimitPerSec:     10,
		AllowIPv6:           false,
	}
}

func testNaabuSpec(t *testing.T) NftRuleSpec {
	t.Helper()
	spec := testHttpxSpec(t)
	spec.SpeaksHTTP = false
	spec.ProxyPort = 0
	spec.RateLimitPerSec = 12
	spec.AllowedDests = []AllowedDest{
		{IP: netip.MustParseAddr("93.184.216.34"), Ports: []int{22, 80, 443}},
		{IP: netip.MustParseAddr("93.184.216.35"), Ports: []int{443}},
	}
	return spec
}

func assertGolden(t *testing.T, name string, got string) {
	t.Helper()
	path := filepath.Join("testdata", "nft_golden", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir golden: %v", err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		return
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v", path, err)
	}
	want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
	if got != want {
		t.Fatalf("golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", name, got, want)
	}
}

func TestNftRulesGoldenFiles(t *testing.T) {
	httpxRules, err := RenderSetupRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset(httpx): %v", err)
	}
	assertGolden(t, "httpx_setup.nft", httpxRules)

	naabuRules, err := RenderSetupRuleset(testNaabuSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset(naabu): %v", err)
	}
	assertGolden(t, "naabu_setup.nft", naabuRules)

	abortRules, err := RenderAbortRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderAbortRuleset: %v", err)
	}
	assertGolden(t, "abort.nft", abortRules)
}

func TestNftRulesSecurityInvariants(t *testing.T) {
	httpxRules, err := RenderSetupRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset: %v", err)
	}
	// Httpx forward chain must have NO accept rule except ct state established,related accept.
	fwdStart := strings.Index(httpxRules, "chain forward {")
	fwdEnd := strings.Index(httpxRules[fwdStart:], "  }\n")
	fwdChain := httpxRules[fwdStart : fwdStart+fwdEnd]
	if strings.Contains(fwdChain, "allow_fwd") {
		t.Fatal("httpx forward chain must not contain allow_fwd (missing DNAT must fail closed)")
	}
	for _, line := range strings.Split(fwdChain, "\n") {
		if strings.Contains(line, " accept") &&
			!strings.Contains(line, "policy accept;") &&
			!strings.Contains(line, "ct state established,related accept") {
			t.Fatalf("unexpected accept rule in httpx forward chain: %q", line)
		}
	}

	// Verify anti-spoof and IPv6 drop precede allow_fwd in non-HTTP (naabu) ruleset.
	naabuRules, err := RenderSetupRuleset(testNaabuSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset(naabu): %v", err)
	}
	idxV6 := strings.Index(naabuRules, "default_drop_v6 drop")
	idxSpoof := strings.Index(naabuRules, "antispoof_drop drop")
	idxAllow := strings.Index(naabuRules, "allow_fwd accept")
	if idxV6 < 0 || idxSpoof < 0 || idxAllow < 0 {
		t.Fatalf("missing expected rules in naabu setup ruleset")
	}
	if idxV6 > idxAllow || idxSpoof > idxAllow {
		t.Fatalf("security rules must precede allow_fwd (v6=%d, spoof=%d, allow=%d)", idxV6, idxSpoof, idxAllow)
	}
	if !strings.Contains(naabuRules, "set job_rate") || !strings.Contains(naabuRules, "update @job_rate") {
		t.Fatal("expected shared dynamic set job_rate and update @job_rate in rate-limited naabu ruleset")
	}

	abortRules, err := RenderAbortRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderAbortRuleset: %v", err)
	}
	if strings.Contains(abortRules, "established,related accept") {
		t.Fatal("abort ruleset must never contain ct state established,related accept")
	}
	if strings.Contains(abortRules, "dnat") {
		t.Fatal("abort ruleset must not contain dnat rules")
	}
}

func TestPerJobUIDAndCTMarkInForwardAndInput(t *testing.T) {
	spec := testHttpxSpec(t)
	spec.ProxyUID = 10123
	rules, err := RenderSetupRuleset(spec)
	if err != nil {
		t.Fatalf("RenderSetupRuleset: %v", err)
	}
	if !strings.Contains(rules, "meta skuid 10123 ct mark set 0x18a86a88") {
		t.Fatal("expected per-job ProxyUID 10123 in output chain")
	}
	if strings.Count(rules, "ct mark set 0x18a86a88") != 3 {
		t.Fatalf("expected ct mark set in forward, input, and output (3 occurrences), got %d",
			strings.Count(rules, "ct mark set 0x18a86a88"))
	}
}

func TestNaabuSharedRateMeter(t *testing.T) {
	spec := testNaabuSpec(t)
	rules, err := RenderSetupRuleset(spec)
	if err != nil {
		t.Fatalf("RenderSetupRuleset: %v", err)
	}
	if strings.Count(rules, "update @job_rate") != 2 {
		t.Fatalf("expected 2 rules updating @job_rate, got %d", strings.Count(rules, "update @job_rate"))
	}

	spec.RateLimitPerSec = 0
	noRate, err := RenderSetupRuleset(spec)
	if err != nil {
		t.Fatalf("RenderSetupRuleset(rate=0): %v", err)
	}
	if strings.Contains(noRate, "job_rate") {
		t.Fatal("expected no job_rate set when RateLimitPerSec=0")
	}
}

func TestCreateTableCollisionSyntax(t *testing.T) {
	rules, err := RenderSetupRuleset(testHttpxSpec(t))
	if err != nil {
		t.Fatalf("RenderSetupRuleset: %v", err)
	}
	if !strings.HasPrefix(rules, "create table inet ow_job_3b1cd8fd\n") {
		t.Fatalf("expected atomic create table on line 1, got: %q", strings.SplitN(rules, "\n", 2)[0])
	}
}

func TestConntrackDeleteArgsNeverContainsAllowedDest(t *testing.T) {
	spec := testNaabuSpec(t)
	argsList, err := ConntrackDeleteArgs(spec.PauseIP, spec.JobMark)
	if err != nil {
		t.Fatalf("ConntrackDeleteArgs: %v", err)
	}
	for _, args := range argsList {
		joined := strings.Join(args, " ")
		for _, d := range spec.AllowedDests {
			if strings.Contains(joined, d.IP.String()) {
				t.Fatalf("ConntrackDeleteArgs must never target AllowedDest %s: %q", d.IP, joined)
			}
		}
	}
	if strings.Join(argsList[2], " ") != "-D -m 0x18a86a88" {
		t.Fatalf("expected exact ct mark delete arg [-D -m 0x18a86a88], got %v", argsList[2])
	}
}

func TestJobNetworkIDsAndValidation(t *testing.T) {
	b, tbl, mark, err := JobNetworkIDs("a-very-long-job-id-that-would-exceed-ifnamsiz-if-used-raw")
	if err != nil {
		t.Fatalf("JobNetworkIDs: %v", err)
	}
	if len(b) > 15 {
		t.Fatalf("bridge name %q exceeds 15-char IFNAMSIZ-1 limit", b)
	}
	if tbl == "" || mark == 0 {
		t.Fatalf("unexpected table=%q mark=%d", tbl, mark)
	}
	if _, _, _, err := JobNetworkIDs("bad/job"); err == nil {
		t.Fatal("expected invalid jobID error")
	}

	badSpec := testHttpxSpec(t)
	badSpec.BridgeName = "ow-br-toolongname16"
	if err := badSpec.Validate(); err == nil {
		t.Fatal("expected bridgeName > 15 chars to fail validation")
	}

	badSpec = testHttpxSpec(t)
	badSpec.ProxyUID = 0
	if err := badSpec.Validate(); err == nil {
		t.Fatal("expected ProxyUID=0 to fail validation")
	}
}

func TestConntrackDeleteArgs(t *testing.T) {
	argsList, err := ConntrackDeleteArgs(netip.MustParseAddr("172.31.0.3"), 0x10abcdef)
	if err != nil {
		t.Fatalf("ConntrackDeleteArgs: %v", err)
	}
	if len(argsList) != 3 {
		t.Fatalf("expected 3 scoped conntrack commands, got %d", len(argsList))
	}
	for _, args := range argsList {
		for _, a := range args {
			if a == "-F" {
				t.Fatal("ConntrackDeleteArgs must never emit global -F flush")
			}
		}
	}
}

func TestRenderIntelRulesetSecurity(t *testing.T) {
	spec := testNaabuSpec(t)
	intelIPs := []netip.Addr{netip.MustParseAddr("104.21.48.1")}
	targetIPs := []netip.Addr{netip.MustParseAddr("93.184.216.34")}

	rules, err := RenderIntelRuleset(spec, intelIPs, targetIPs)
	if err != nil {
		t.Fatalf("RenderIntelRuleset: %v", err)
	}
	if !strings.Contains(rules, "ip daddr 93.184.216.34 counter name default_drop_fwd drop") {
		t.Fatal("expected explicit drop rule for client target IP")
	}
	if !strings.Contains(rules, "ip daddr 104.21.48.1 tcp dport 443 counter name allow_intel_fwd accept") {
		t.Fatal("expected TCP 443 allow rule for pinned intel IP")
	}
	if !strings.Contains(rules, "meta nfproto ipv6 counter name default_drop_v6 drop") {
		t.Fatal("expected IPv6 drop rule")
	}
	if !strings.Contains(rules, "antispoof_drop drop") {
		t.Fatal("expected anti-spoof drop rule")
	}
	if strings.Contains(rules, "dnat") {
		t.Fatal("intel ruleset must not contain dnat rules")
	}

	// Reject private/metadata/loopback IPs.
	for _, bad := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1"} {
		if _, err := RenderIntelRuleset(spec, []netip.Addr{netip.MustParseAddr(bad)}, targetIPs); err == nil {
			t.Errorf("expected private/reserved intel IP %s to be rejected", bad)
		}
	}
	// Reject overlap with client target IP.
	if _, err := RenderIntelRuleset(spec, targetIPs, targetIPs); err == nil {
		t.Fatal("expected intel IP overlapping client target IP to be rejected")
	}
}

func TestNftRulesTLSToolsPassthroughNoDNAT(t *testing.T) {
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	for _, tool := range []string{"testssl", "sslyze"} {
		t.Run(tool, func(t *testing.T) {
			m, err := loader.Load(tool)
			if err != nil {
				t.Fatalf("load %s: %v", tool, err)
			}
			if !m.NeedsTLSPassthrough {
				t.Fatalf("%s manifest must explicitly set needs_tls_passthrough: true", tool)
			}
			if m.SpeaksHTTP {
				t.Fatalf("%s manifest must explicitly set speaks_http: false", tool)
			}

			// Keep the runtime network fixture, but source both policy switches from
			// the real manifest so flag mutations are caught by this passthrough test.
			spec := testHttpxSpec(t)
			spec.SpeaksHTTP = m.SpeaksHTTP
			spec.NeedsTLSPassthrough = m.NeedsTLSPassthrough
			rules, err := RenderSetupRuleset(spec)
			if err != nil {
				t.Fatalf("RenderSetupRuleset(%s): %v", tool, err)
			}
			if !strings.Contains(rules, "dnat ip to") {
				t.Fatalf("%s passthrough ruleset must DNAT to proxy:\n%s", tool, rules)
			}
			if !strings.Contains(rules, "default_drop_fwd drop") {
				t.Fatalf("%s passthrough ruleset must contain default_drop_fwd drop:\n%s", tool, rules)
			}
			if strings.Contains(rules, "allow_fwd accept") {
				t.Fatalf("%s passthrough ruleset must not allow direct forward bypass:\n%s", tool, rules)
			}
		})
	}
}

func TestNftRules_ExcludedCIDRsDropBeforeAcceptAndDNAT(t *testing.T) {
	spec := testHttpxSpec(t)
	spec.ExcludedCIDRs = []netip.Prefix{
		netip.MustParsePrefix("198.51.100.128/25"),
		netip.MustParsePrefix("2001:db8:1:8000::/49"),
	}
	rules, err := RenderSetupRuleset(spec)
	if err != nil {
		t.Fatalf("RenderSetupRuleset: %v", err)
	}
	// Prerouting filter chain must run before dstnat (-10) and must not put drops inside nat chain.
	preFilterIdx := strings.Index(rules, "chain prerouting_filter {\n    type filter hook prerouting priority dstnat - 20;")
	preNatIdx := strings.Index(rules, "chain prerouting {\n    type nat hook prerouting priority dstnat - 10;")
	if preFilterIdx < 0 || preNatIdx < 0 || preFilterIdx > preNatIdx {
		t.Fatalf("expected prerouting_filter (dstnat - 20) before prerouting nat (dstnat - 10):\n%s", rules)
	}
	natSection := rules[preNatIdx:]
	if strings.Contains(natSection, " drop") {
		t.Fatalf("nat prerouting chain must not contain drop rules:\n%s", natSection)
	}
	for _, want := range []string{
		`ip daddr 198.51.100.128/25 counter name excluded_cidr_drop drop`,
		`ip6 daddr 2001:db8:1:8000::/49 counter name excluded_cidr_drop drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing rule %q in:\n%s", want, rules)
		}
	}
	// Output chain: excluded_cidr_drop must appear before allow_output accept.
	outIdx := strings.Index(rules, "chain output {")
	outSection := rules[outIdx:]
	if strings.Index(outSection, "excluded_cidr_drop drop") > strings.Index(outSection, "allow_output accept") {
		t.Fatalf("excluded_cidr_drop must appear before allow_output accept:\n%s", outSection)
	}

	// Host-bit and IPv4-mapped excluded CIDRs must fail validation.
	for _, bad := range []netip.Prefix{
		netip.MustParsePrefix("198.51.100.5/24"),
		netip.MustParsePrefix("::ffff:198.51.100.0/120"),
	} {
		badSpec := testHttpxSpec(t)
		badSpec.ExcludedCIDRs = []netip.Prefix{bad}
		if err := badSpec.Validate(); err == nil {
			t.Fatalf("expected ExcludedCIDRs=%s to fail validation", bad)
		}
	}
}
