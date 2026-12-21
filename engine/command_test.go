package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"go.yaml.in/yaml/v3"
)

func naabuManifest() contracts.ToolManifest {
	return contracts.ToolManifest{
		Name:            "naabu",
		AllowedFlags:    []string{"-scan-type", "-Pn", "-silent", "-json", "-rate", "-p"},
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

func TestFlagsMissingFromManifestAllowlistRejected(t *testing.T) {
	cases := []string{"-o", "--output", "-list", "-config", "-proxy", "-http-proxy", "-resume"}
	for _, flag := range cases {
		m := contracts.ToolManifest{
			AllowedFlags:    []string{"-safe"},
			CommandTemplate: []string{"tool", flag, "/tmp/out"},
		}
		_, err := BuildArgv(m, nil, nil, 10)
		if err == nil {
			t.Errorf("expected error for forbidden flag %q", flag)
		}
	}
}

func TestManifestAllowedFlagsAreExplicit(t *testing.T) {
	m := contracts.ToolManifest{
		AllowedFlags:    []string{"-silent"},
		CommandTemplate: []string{"tool", "-silent", "{{targets}}"},
	}
	if _, err := BuildArgv(m, nil, nil, 10); err != nil {
		t.Fatalf("allowlisted flag rejected: %v", err)
	}
	m.CommandTemplate = []string{"tool", "-redirect-output", "{{targets}}"}
	if _, err := BuildArgv(m, nil, nil, 10); err == nil {
		t.Fatal("expected command flag absent from manifest allowlist to be rejected")
	}
	m.AllowedFlags = []string{"-silent", "-silent"}
	if _, err := BuildArgv(m, nil, nil, 10); err == nil {
		t.Fatal("expected duplicate allowed flags to be rejected")
	}
}

func TestNormalizeInputTargetsUsesCanonicalValues(t *testing.T) {
	domains, err := NormalizeInputTargets("domains", []string{"API.Example.COM."})
	if err != nil || strings.Join(domains, ",") != "api.example.com" {
		t.Fatalf("normalized domains = %v, err=%v", domains, err)
	}
	urls, err := NormalizeInputTargets("urls", []string{"HTTPS://Example.COM"})
	if err != nil || strings.Join(urls, ",") != "https://Example.COM" {
		t.Fatalf("normalized urls = %v, err=%v", urls, err)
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
		AllowedFlags:    []string{"-safe"},
		CommandTemplate: []string{"tool", "-safe", "{{unknown}}"},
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

	targets := []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	domains := []string{"example.com"}
	urls := []string{"https://example.com/"}
	ports := []uint16{80, 443}
	checked := 0

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		manifestPath := filepath.Join(toolsDir, entry.Name(), "manifest.yaml")
		data, err := os.ReadFile(manifestPath)
		if err != nil {
			continue
		}
		t.Run(entry.Name(), func(t *testing.T) {
			var m contracts.ToolManifest
			if err := yaml.Unmarshal(data, &m); err != nil {
				t.Fatalf("parse manifest %s: %v", entry.Name(), err)
			}
			var (
				argv []string
				err  error
			)
			switch m.InputType {
			case "domains":
				argv, err = BuildDomainArgv(m, domains, ports, 10)
			case "urls":
				argv, err = BuildURLArgv(m, urls, ports, 10)
			default:
				argv, err = BuildArgv(m, targets, ports, 10)
			}
			if err != nil {
				t.Fatalf("argv builder failed for %s (input_type=%s): %v", entry.Name(), m.InputType, err)
			}
			if len(argv) == 0 {
				t.Fatalf("argv builder returned empty argv for %s", entry.Name())
			}
		})
		checked++
	}

	if checked == 0 {
		t.Fatal("no tool manifests found in tools/")
	}
}

func TestValidateDomainSecurity(t *testing.T) {
	valid := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"API.Example.COM.", "api.example.com"},
		{"sub-1.stage.example.com", "sub-1.stage.example.com"},
		{"xn--bcher-kva.example.com", "xn--bcher-kva.example.com"},
	}
	for _, tc := range valid {
		got, err := ValidateDomain(tc.in)
		if err != nil {
			t.Errorf("ValidateDomain(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("ValidateDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"*.example.com",
		"-proxy=http://evil.com",
		"127.0.0.1",
		"example.com;id",
		"example.com -o /tmp/x",
		"ex ample.com",
		"еxample.com", // Cyrillic homograph
		"foo..example.com",
		"-bad.example.com",
		"bad-.example.com",
		"0x7f.0.0.1",
		"0177.0.0.1",
		"127.1",
		"169.254.43518",
		"0xa9.0xfe.0xa9.0xfe",
	}
	for _, bad := range invalid {
		if _, err := ValidateDomain(bad); err == nil {
			t.Errorf("ValidateDomain(%q) expected error", bad)
		}
	}
}

func TestValidateURLSecurity(t *testing.T) {
	valid := []string{
		"https://example.com/api/v1?x=1",
		"http://93.184.216.34:8080/health",
	}
	for _, u := range valid {
		if _, err := ValidateURL(u); err != nil {
			t.Errorf("ValidateURL(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"ftp://example.com/file",
		"https://user:pass@example.com/",
		"https://example.com/a b",
		"https://example.com/a;id",
		"https://example.com/\x00",
		"-proxy=http://evil.com",
		"https://*.example.com/",
	}
	for _, bad := range invalid {
		if _, err := ValidateURL(bad); err == nil {
			t.Errorf("ValidateURL(%q) expected error", bad)
		}
	}
}

func TestBuildDomainAndURLArgv(t *testing.T) {
	dm := contracts.ToolManifest{
		Name:            "subfinder",
		AllowedFlags:    []string{"-silent", "-json", "-rate-limit"},
		CommandTemplate: []string{"-silent", "-json", "-rate-limit", "{{rate}}", "{{targets}}"},
	}
	argv, err := BuildDomainArgv(dm, []string{"example.com"}, nil, 5)
	if err != nil {
		t.Fatalf("BuildDomainArgv error: %v", err)
	}
	if strings.Join(argv, " ") != "-silent -json -rate-limit 5 -- example.com" {
		t.Fatalf("unexpected argv: %v", argv)
	}

	um := contracts.ToolManifest{
		Name:            "katana",
		AllowedFlags:    []string{"-silent", "-jsonl", "-rl", "-u"},
		CommandTemplate: []string{"-silent", "-jsonl", "-rl", "{{rate}}", "-u", "{{targets}}"},
	}
	uargv, err := BuildURLArgv(um, []string{"https://example.com/", "https://api.example.com/"}, nil, 10)
	if err != nil {
		t.Fatalf("BuildURLArgv error: %v", err)
	}
	wantURLArgv := "-silent -jsonl -rl 10 -u https://example.com/ -u https://api.example.com/"
	if strings.Join(uargv, " ") != wantURLArgv {
		t.Fatalf("unexpected url argv: got %q, want %q", strings.Join(uargv, " "), wantURLArgv)
	}

	subm := contracts.ToolManifest{
		Name:            "subfinder",
		AllowedFlags:    []string{"-silent", "-json", "-d"},
		CommandTemplate: []string{"-silent", "-json", "-d", "{{targets}}"},
	}
	sargv, err := BuildDomainArgv(subm, []string{"a.example.com", "b.example.com"}, nil, 5)
	if err != nil {
		t.Fatalf("BuildDomainArgv flag error: %v", err)
	}
	wantSubArgv := "-silent -json -d a.example.com -d b.example.com"
	if strings.Join(sargv, " ") != wantSubArgv {
		t.Fatalf("unexpected domain flag argv: got %q, want %q", strings.Join(sargv, " "), wantSubArgv)
	}

	if _, err := BuildDomainArgv(dm, []string{"-proxy=http://evil"}, nil, 5); err == nil {
		t.Fatal("expected flag smuggling rejection in BuildDomainArgv")
	}
	if _, err := BuildURLArgv(um, []string{"file:///etc/passwd"}, nil, 5); err == nil {
		t.Fatal("expected scheme rejection in BuildURLArgv")
	}
	for _, flag := range []string{"-output", "--list", "-l", "-pc", "-oJ", "-hp", "-up", "-proxy=http://evil"} {
		bad := contracts.ToolManifest{Name: "x", AllowedFlags: []string{"-safe"}, CommandTemplate: []string{flag}}
		if _, err := BuildDomainArgv(bad, []string{"example.com"}, nil, 5); err == nil {
			t.Errorf("expected forbidden flag %q to be rejected", flag)
		}
	}
}

func TestCheckAllowedFlags_ExactPinning(t *testing.T) {
	allowed := []string{"--json_out=-", "--tls_config=disable", "--quiet"}

	// Exact pinned tokens pass.
	if err := checkAllowedFlags([]string{"--tls_config=disable", "--quiet", "--json_out=-"}, allowed); err != nil {
		t.Fatalf("expected pinned flags to pass: %v", err)
	}

	// Single-dash flags and exact comma-separated policy lists are valid pins.
	listFlags := []string{
		"-type=http,ssl",
		"-exclude-type=code,file,headless,javascript",
		"-tags=cve,misconfig,exposure,ssl,tech",
		"-exclude-tags=dos,fuzz,intrusive",
	}
	if err := checkAllowedFlags(listFlags, listFlags); err != nil {
		t.Fatalf("expected single-dash comma-list pins to pass: %v", err)
	}

	cases := []struct {
		name     string
		template []string
		allowed  []string
	}{
		{"wrong pinned value with slash", []string{"--json_out=/tmp/x"}, allowed},
		{"wrong pinned value plain", []string{"--json_out=out.json"}, allowed},
		{"space-separated form of pinned flag", []string{"--json_out", "-"}, allowed},
		{"repeated pinned flag exact", []string{"--json_out=-", "--json_out=-"}, allowed},
		{"pinned flag followed by evil override", []string{"--json_out=-", "--json_out=/tmp/x"}, allowed},
		{"bare flag with =value rejected", []string{"--quiet=1"}, allowed},
		{"dot-dot in allowed pinned value rejected", []string{"--json_out=.."}, []string{"--json_out=.."}},
		{"slash in allowed pinned value rejected", []string{"--json_out=/tmp/x"}, []string{"--json_out=/tmp/x"}},
		{"colon in allowed pinned value rejected", []string{"--https_tunnel=http:x"}, []string{"--https_tunnel=http:x"}},
		{"single-dash comma-list space-separated rejected", []string{"-tags", "cve,misconfig"}, []string{"-tags=cve,misconfig"}},
		{"single-dash repeated tags rejected", []string{"-tags=cve,misconfig", "-tags=intrusive"}, []string{"-tags=cve,misconfig", "-tags=intrusive"}},
		{"empty comma-list item rejected", []string{"-tags=cve,,intrusive"}, []string{"-tags=cve,,intrusive"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkAllowedFlags(tc.template, tc.allowed); err == nil {
				t.Fatalf("%s: expected rejection, got nil", tc.name)
			}
		})
	}
}

func TestValueFlags(t *testing.T) {
	t.Run("skips_next_token_even_starting_with_dash", func(t *testing.T) {
		tmpl := []string{"-t", "{{targets}}", "-z", "-config spider.postForm=false -config spider.maxChildren=50"}
		allowed := []string{"-t", "-z"}
		if err := checkAllowedFlags(tmpl, allowed, "-z"); err != nil {
			t.Fatalf("expected ValueFlags to skip -z value token, got: %v", err)
		}
		// Without -z in valueFlags, the -config... value token is rejected as an unknown flag.
		if err := checkAllowedFlags(tmpl, allowed); err == nil {
			t.Fatal("expected checkAllowedFlags without ValueFlags to reject -config... value token")
		}
	})

	t.Run("trailing_value_flag_errors", func(t *testing.T) {
		tmpl := []string{"-t", "{{targets}}", "-z"}
		allowed := []string{"-t", "-z"}
		if err := checkAllowedFlags(tmpl, allowed, "-z"); err == nil {
			t.Fatal("expected trailing value flag with no following token to fail")
		}
	})

	t.Run("value_flag_must_be_subset_of_allowed_flags", func(t *testing.T) {
		tmpl := []string{"-t", "{{targets}}"}
		allowed := []string{"-t"}
		if err := checkAllowedFlags(tmpl, allowed, "-z"); err == nil {
			t.Fatal("expected value flag outside allowed_flags to fail")
		}
	})
}

func TestAllRepoManifestsLoadAndTLSSafety(t *testing.T) {
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	tools := []string{"cdncheck", "dnsx", "httpx", "katana", "naabu", "sslyze", "subfinder", "testssl", "tlsx"}
	for _, name := range tools {
		m, err := loader.Load(name)
		if err != nil {
			t.Fatalf("manifest %s failed to load: %v", name, err)
		}
		if name == "testssl" || name == "sslyze" {
			if !m.NeedsTLSPassthrough || m.SpeaksHTTP {
				t.Fatalf("%s must have needs_tls_passthrough=true and speaks_http=false", name)
			}
			if m.Tier != contracts.TierSafeActive {
				t.Fatalf("%s must be safe-active, got %s", name, m.Tier)
			}
			if _, err := BuildArgv(m, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, []uint16{443}, 10); err != nil {
				t.Fatalf("%s BuildArgv failed on valid IP: %v", name, err)
			}
		}
	}

	// Out-of-scope hostname must be rejected by ParseTargets before container start.
	if _, err := ParseTargets([]string{"evil.example.com"}); err == nil {
		t.Fatal("expected hostname rejected by ParseTargets for hosts-input TLS tools")
	}

	// Disallowed dangerous flags must be rejected.
	testssl, _ := loader.Load("testssl")
	for _, bad := range []string{"--jsonfile", "--logfile", "--csvfile", "--outfile", "--file", "--proxy", "--add-ca", "--heartbleed", "--ccs"} {
		badM := testssl
		badM.CommandTemplate = append(append([]string(nil), testssl.CommandTemplate...), bad)
		if _, err := BuildArgv(badM, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, []uint16{443}, 10); err == nil {
			t.Errorf("testssl: expected disallowed flag %q rejected", bad)
		}
	}

	sslyze, _ := loader.Load("sslyze")
	for _, bad := range []string{"--targets_in", "--https_tunnel", "--heartbleed", "--openssl_ccs", "--reneg", "--robot", "--json_out=/tmp/x", "--json_out"} {
		badM := sslyze
		badM.CommandTemplate = append(append([]string(nil), sslyze.CommandTemplate...), bad)
		if _, err := BuildArgv(badM, []netip.Addr{netip.MustParseAddr("93.184.216.34")}, []uint16{443}, 10); err == nil {
			t.Errorf("sslyze: expected disallowed flag %q rejected", bad)
		}
	}
}

func TestTLSToolsDockerfilesHardened(t *testing.T) {
	sslyzeDF, err := os.ReadFile(filepath.Join("..", "tools", "sslyze", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(sslyzeDF)
	for _, want := range []string{"@sha256:", "--require-hashes", "--only-binary=:all:", "USER 10001:10001"} {
		if !strings.Contains(s, want) {
			t.Errorf("sslyze Dockerfile missing %q", want)
		}
	}

	testsslDF, err := os.ReadFile(filepath.Join("..", "tools", "testssl", "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	ts := string(testsslDF)
	for _, want := range []string{"@sha256:", "TESTSSL_COMMIT=", "sha256sum -c -", "USER 10001:10001", "run_testssl.sh"} {
		if !strings.Contains(ts, want) {
			t.Errorf("testssl Dockerfile missing %q", want)
		}
	}

	wrapperBytes, err := os.ReadFile(filepath.Join("..", "tools", "testssl", "run_testssl.sh"))
	if err != nil {
		t.Fatal(err)
	}
	wrapper := string(wrapperBytes)
	for _, want := range []string{
		`out="$(mktemp /tmp/testssl-json.XXXXXX)"`,
		`trap 'rm -f "$out"' EXIT`,
		`/opt/testssl/testssl.sh --quiet --color 0 --jsonfile "$out" "$@" >&2 || rc=$?`,
		`cat "$out"`,
	} {
		if !strings.Contains(wrapper, want) {
			t.Errorf("testssl wrapper missing safe-output behavior %q", want)
		}
	}
	if strings.Contains(wrapper, `cat "$@"`) {
		t.Fatal("testssl wrapper must not pass caller-controlled arguments as the cat path")
	}
}
