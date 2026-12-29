package engine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

func loadZAPManifestForTest(t *testing.T) contracts.ToolManifest {
	t.Helper()
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("zap")
	if err != nil {
		t.Fatalf("load zap manifest: %v", err)
	}
	return m
}

func makeZAPTestJobAndScope(targets []string) (contracts.ScanJob, contracts.ScopeRecord) {
	now := time.Now().UTC()
	scope := testScope(false)
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(10 * time.Minute).Format(time.RFC3339)
	job := contracts.ScanJob{
		Version:      "1.0.0",
		JobID:        "job-zap-test-1",
		EngagementID: "eng-1",
		Tool:         "zap",
		Tier:         contracts.TierPassive,
		ScopeSHA256:  strings.Repeat("0", 64),
		PinnedDNS:    map[string][]string{"example.com": {"93.184.216.34"}},
		Targets:      targets,
	}
	return job, scope
}

func newZAPTestController(t *testing.T, sb Sandbox, runner ContainerRunner, loader *ManifestLoader, imageID string) *JobController {
	t.Helper()
	ctrl := NewJobController(sb, runner, loader, 18080)
	ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) {
		return imageID + "\n", nil
	}
	if err := ctrl.SetProxyTrafficMonitor(&fakeProxyTrafficMonitor{}); err != nil {
		t.Fatalf("SetProxyTrafficMonitor: %v", err)
	}
	if err := ctrl.SetProxyCACertPEM(testProxyCACertPEM(t)); err != nil {
		t.Fatalf("SetProxyCACertPEM: %v", err)
	}
	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}
	return ctrl
}

// 1. Manifest policy + golden argv test (single -z element, no embedded quotes).
func TestZAPManifestPolicyAndArgv(t *testing.T) {
	m := loadZAPManifestForTest(t)
	if !m.SpeaksHTTP || m.NeedsTLSPassthrough || m.RequiresHTTP2 {
		t.Fatalf("zap manifest must enforce HTTP/1.1 interception: speaks_http=%v passthrough=%v http2=%v",
			m.SpeaksHTTP, m.NeedsTLSPassthrough, m.RequiresHTTP2)
	}
	if m.Tier != contracts.TierPassive {
		t.Fatalf("zap manifest tier = %q, want %q", m.Tier, contracts.TierPassive)
	}
	if m.ImageID == "" {
		t.Fatal("zap manifest must pin local image_id")
	}
	if err := validateHTTPToolProxyRequirements(m, true, true); err != nil {
		t.Fatalf("validateHTTPToolProxyRequirements: %v", err)
	}
	if err := validateZAPCommandTemplate(m.CommandTemplate); err != nil {
		t.Fatalf("validateZAPCommandTemplate: %v", err)
	}

	argv, err := BuildURLArgv(m, []string{"https://example.com"}, []uint16{443}, 10)
	if err != nil {
		t.Fatalf("BuildURLArgv: %v", err)
	}

	want := []string{
		"-t",
		"https://example.com",
		"-m",
		"5",
		"-T",
		"10",
		"-I",
		"-s",
		"-J",
		"report.json",
		"-z",
		"-config ajaxSpider.enabled=false -config spider.maxChildren=500 -config spider.maxDepth=5 -config api.addrs.addr.name=127.0.0.1 -config api.addrs.addr.regex=false -config api.disablekey=true",
	}
	if len(argv) != len(want) {
		t.Fatalf("BuildURLArgv len = %d, want %d\ngot:  %q\nwant: %q", len(argv), len(want), argv, want)
	}
	for i := range want {
		if argv[i] != want[i] {
			t.Fatalf("argv[%d] = %q, want %q", i, argv[i], want[i])
		}
	}
	if strings.ContainsAny(argv[len(argv)-1], `"'`) {
		t.Fatalf("-z value must not contain embedded quotes: %q", argv[len(argv)-1])
	}
}

// 2. Manifest rejects unsafe flags (-a, --ajax-spider, or unlisted).
func TestZAPManifestRejectsUnsafeFlags(t *testing.T) {
	m := loadZAPManifestForTest(t)
	badTemplates := [][]string{
		{"-t", "{{targets}}", "-a"},
		{"-t", "{{targets}}", "--ajax-spider"},
		{"-t", "{{targets}}", "-unknown"},
	}
	for _, tmpl := range badTemplates {
		bad := m
		bad.CommandTemplate = tmpl
		if err := checkAllowedFlags(bad.CommandTemplate, bad.AllowedFlags, bad.ValueFlags...); err == nil {
			if err2 := validateZAPCommandTemplate(bad.CommandTemplate); err2 == nil {
				t.Fatalf("expected error for unsafe template %v", tmpl)
			}
		}
	}
}

// 3. ValueFlags rejects missing value or unlisted flag after value.
func TestZAPManifestValueFlagsRejectsInjectedToken(t *testing.T) {
	m := loadZAPManifestForTest(t)
	if err := checkAllowedFlags([]string{"-t", "{{targets}}", "-z"}, m.AllowedFlags, m.ValueFlags...); err == nil {
		t.Fatal("expected error when -z has no value")
	}
	if err := checkAllowedFlags([]string{"-t", "{{targets}}", "-z", "-config api.disablekey=true", "-a"}, m.AllowedFlags, m.ValueFlags...); err == nil {
		t.Fatal("expected error when unlisted -a follows -z value")
	}
}

// 4. Single-target guard rejects 0 or >1 targets for ZAP.
func TestZAPSingleTargetGuard(t *testing.T) {
	m := loadZAPManifestForTest(t)
	for _, targets := range [][]string{nil, {"https://example.com", "https://example.org"}} {
		sb := &mockSandbox{}
		runner := &mockRunner{}
		ctrl := newZAPTestController(t, sb, runner, NewManifestLoader("../tools"), m.ImageID)
		job, scope := makeZAPTestJobAndScope(targets)
		_, err := ctrl.RunJob(context.Background(), job, scope)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "exactly 1 target") {
			t.Fatalf("targets=%v: expected single-target error, got %v", targets, err)
		}
		if sb.createCalled {
			t.Fatalf("targets=%v: sandbox should not be created before single-target check", targets)
		}
	}
}

type zapMockRunner struct {
	*mockRunner
	buildStdout func(nonce string) []byte
}

func (z *zapMockRunner) Create(ctx context.Context, spec ContainerSpec) (string, error) {
	id, err := z.mockRunner.Create(ctx, spec)
	if err == nil && z.buildStdout != nil {
		z.mu.Lock()
		z.captureData = z.buildStdout(spec.Env["ORIONWEAVE_REPORT_NONCE"])
		z.mu.Unlock()
	}
	return id, err
}

func runZAPMockJob(t *testing.T, exitCode int, truncated bool, buildStdout func(nonce string) []byte) (*mockRunner, []byte, error) {
	t.Helper()
	m := loadZAPManifestForTest(t)
	sb := &mockSandbox{}
	runner := &mockRunner{
		waitResult:       ContainerResult{ExitCode: exitCode},
		captureTruncated: truncated,
	}
	origRunner := &zapMockRunner{
		mockRunner:  runner,
		buildStdout: buildStdout,
	}
	ctrl := newZAPTestController(t, sb, origRunner, NewManifestLoader("../tools"), m.ImageID)
	job, scope := makeZAPTestJobAndScope([]string{"https://example.com"})
	out, err := ctrl.RunJob(context.Background(), job, scope)
	return runner, out, err
}

// 5-7. Exit code tests: 0 succeeds, 1 (WARN) succeeds, 2/3 fails.
func TestZAPExitCodeZeroSuccess(t *testing.T) {
	runner, out, err := runZAPMockJob(t, 0, false, func(nonce string) []byte {
		return []byte("@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@\n{\"site\":[]}\n@@ORIONWEAVE_REPORT_" + nonce + "_END@@\n")
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(out) != `{"site":[]}` {
		t.Fatalf("got %q, want %q", string(out), `{"site":[]}`)
	}
	if !runner.createSpec.TmpfsZapWrk || runner.createSpec.User != "1000:1000" {
		t.Fatalf("expected TmpfsZapWrk=true and User=1000:1000, got %+v", runner.createSpec)
	}
}

func TestZAPExitCodeOneWarningStillSucceeds(t *testing.T) {
	_, out, err := runZAPMockJob(t, 1, false, func(nonce string) []byte {
		return []byte("WARN-NEW: X-Content-Type-Options\n@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@\n{\"site\":[{\"alerts\":[]}]}\n@@ORIONWEAVE_REPORT_" + nonce + "_END@@\n")
	})
	if err != nil {
		t.Fatalf("exit code 1 (WARN) should succeed, got error: %v", err)
	}
	if !strings.Contains(string(out), `"alerts":[]`) {
		t.Fatalf("unexpected output: %q", string(out))
	}
}

func TestZAPExitCodeTwoOrThreeFails(t *testing.T) {
	for _, code := range []int{2, 3} {
		_, _, err := runZAPMockJob(t, code, false, func(nonce string) []byte {
			return []byte("@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@\n{\"site\":[]}\n@@ORIONWEAVE_REPORT_" + nonce + "_END@@\n")
		})
		if err == nil {
			t.Fatalf("expected error for exit code %d", code)
		}
	}
}

// 8. 12 MiB stdout cap returns ErrStdoutTruncated.
func TestZAPStdoutCap12MiB(t *testing.T) {
	_, _, err := runZAPMockJob(t, 0, true, func(nonce string) []byte {
		return []byte("truncated")
	})
	if !errors.Is(err, ErrStdoutTruncated) {
		t.Fatalf("expected ErrStdoutTruncated, got %v", err)
	}
}

// 9-14. Sentinel extraction unit tests.
func TestZAPSentinelExtractHappyPath(t *testing.T) {
	nonce := "abc123def456"
	raw := "noise before\n@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@\n{\"ok\":true}\n@@ORIONWEAVE_REPORT_" + nonce + "_END@@\nnoise after\n"
	got, err := extractSentinelReport([]byte(raw), nonce)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != `{"ok":true}` {
		t.Fatalf("got %q", string(got))
	}
}

func TestZAPSentinelExtractMissingBegin(t *testing.T) {
	nonce := "abc123def456"
	if _, err := extractSentinelReport([]byte("{\"ok\":true}\n@@ORIONWEAVE_REPORT_"+nonce+"_END@@\n"), nonce); err == nil {
		t.Fatal("expected error for missing begin sentinel")
	}
}

func TestZAPSentinelExtractMissingEnd(t *testing.T) {
	nonce := "abc123def456"
	if _, err := extractSentinelReport([]byte("@@ORIONWEAVE_REPORT_"+nonce+"_BEGIN@@\n{\"ok\":true}\n"), nonce); err == nil {
		t.Fatal("expected error for missing end sentinel")
	}
}

func TestZAPSentinelExtractNonceMismatch(t *testing.T) {
	raw := "@@ORIONWEAVE_REPORT_wrongnonce_BEGIN@@\n{\"ok\":true}\n@@ORIONWEAVE_REPORT_wrongnonce_END@@\n"
	if _, err := extractSentinelReport([]byte(raw), "expectednonce"); err == nil {
		t.Fatal("expected error for nonce mismatch")
	}
}

func TestZAPSentinelExtractInnerSentinelRejected(t *testing.T) {
	nonce := "abc123def456"
	raw := "@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@\n@@ORIONWEAVE_REPORT_spoof_BEGIN@@\n@@ORIONWEAVE_REPORT_" + nonce + "_END@@\n"
	if _, err := extractSentinelReport([]byte(raw), nonce); err == nil {
		t.Fatal("expected error for inner sentinel marker")
	}
}

func TestZAPSentinelExtractEmptyPayload(t *testing.T) {
	nonce := "abc123def456"
	raw := "@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@\n   \n@@ORIONWEAVE_REPORT_" + nonce + "_END@@\n"
	if _, err := extractSentinelReport([]byte(raw), nonce); err == nil {
		t.Fatal("expected error for empty payload")
	}
}

func baseZAPNftSpec() NftRuleSpec {
	return NftRuleSpec{
		JobID:      "job-zap-nft",
		BridgeName: "ow-br-12345678",
		TableName:  "ow_job_12345678",
		PauseIP:    netip.MustParseAddr("172.31.0.2"),
		GatewayIP:  netip.MustParseAddr("172.31.0.254"),
		ProxyPort:  8443,
		ProxyUID:   1000,
		JobMark:    1,
		SpeaksHTTP: true,
		AllowedDests: []AllowedDest{
			{IP: netip.MustParseAddr("93.184.216.34"), Ports: []int{80, 443}},
		},
	}
}

// 15. nftables ZAP API port loopback-only drop rule.
func TestZAPNftRulesLoopbackOnly(t *testing.T) {
	baseSpec := baseZAPNftSpec()

	withoutZAP, err := RenderSetupRuleset(baseSpec)
	if err != nil {
		t.Fatalf("RenderSetupRuleset without ZAP: %v", err)
	}
	if strings.Contains(withoutZAP, "zap_api_drop") {
		t.Fatalf("did not expect zap_api_drop when ZAPAPIPort == 0:\n%s", withoutZAP)
	}

	withZAP := baseSpec
	withZAP.ZAPAPIPort = 8090
	rendered, err := RenderSetupRuleset(withZAP)
	if err != nil {
		t.Fatalf("RenderSetupRuleset with ZAP: %v", err)
	}
	if !strings.Contains(rendered, "counter zap_api_drop { }") {
		t.Fatalf("missing zap_api_drop counter:\n%s", rendered)
	}
	if !strings.Contains(rendered, `iifname != "lo" tcp dport 8090 counter name zap_api_drop drop`) {
		t.Fatalf("missing loopback-only ZAP API drop rule:\n%s", rendered)
	}
}

// 16-17. ZAPAPIPort validation.
func TestZAPPortValidationRejectsNegativeOrOutOfRange(t *testing.T) {
	for _, port := range []int{-1, 65536} {
		spec := baseZAPNftSpec()
		spec.ZAPAPIPort = port
		if err := spec.Validate(); err == nil {
			t.Fatalf("expected Validate error for ZAPAPIPort=%d", port)
		}
	}
}

func TestZAPPortValidationAllowsValidPort(t *testing.T) {
	spec := baseZAPNftSpec()
	spec.ZAPAPIPort = 8090
	if err := spec.Validate(); err != nil {
		t.Fatalf("unexpected Validate error: %v", err)
	}
}

// 18-19. Temp report 0600 permissions & cleanup.
func TestZAPTempReportFileMode0600(t *testing.T) {
	path, err := writeZAPTempReport([]byte(`{"site":[]}`))
	if err != nil {
		t.Fatalf("writeZAPTempReport: %v", err)
	}
	defer os.Remove(path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat temp report: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}
}

func TestZAPTempReportDeletedAfterRun(t *testing.T) {
	before, err := filepath.Glob(filepath.Join(os.TempDir(), "orionweave-zap-report-*.json"))
	if err != nil {
		t.Fatalf("glob before: %v", err)
	}
	_, _, err = runZAPMockJob(t, 0, false, func(nonce string) []byte {
		return []byte("@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@\n{\"site\":[]}\n@@ORIONWEAVE_REPORT_" + nonce + "_END@@\n")
	})
	if err != nil {
		t.Fatalf("runZAPMockJob: %v", err)
	}
	after, err := filepath.Glob(filepath.Join(os.TempDir(), "orionweave-zap-report-*.json"))
	if err != nil {
		t.Fatalf("glob after: %v", err)
	}
	if len(after) > len(before) {
		t.Fatalf("temp report leaked: before=%d after=%d", len(before), len(after))
	}
}

// 20. Controller template guard & wrapper passive-only check (whole-token -a vs -api).
func TestZAPControllerTemplateGuard(t *testing.T) {
	m := loadZAPManifestForTest(t)
	if err := validateZAPCommandTemplate(m.CommandTemplate); err != nil {
		t.Fatalf("manifest template should pass: %v", err)
	}
	// Whole-token -api outside -z passes the standalone -a check; -api inside -z is rejected by the strict -z allowlist.
	if err := validateZAPCommandTemplate([]string{"-t", "{{targets}}", "-api", "-z", "-config api.disablekey=true"}); err != nil {
		t.Fatalf("expected -api outside -z to pass whole-token -a check: %v", err)
	}
	if err := validateZAPCommandTemplate([]string{"-t", "{{targets}}", "-z", "-config api.disablekey=true -api"}); err == nil {
		t.Fatal("expected -api inside -z value to be rejected by strict -z allowlist")
	}
	for _, bad := range [][]string{
		{"-t", "{{targets}}", "-a"},
		{"-t", "{{targets}}", " -a "},
		{"-t", "{{targets}}", "-j"},
		{"-t", "{{targets}}", "--ajax"},
		{"-t", "{{targets}}", "--ajax-spider"},
		{"-t", "{{targets}}", "-z", "-config ajaxSpider.enabled=true"},
		{"-t", "{{targets}}", "-z", "-addoninstall foo"},
		{"zap-full-scan.py", "-t", "{{targets}}"},
		{"zap-api-scan.py", "-t", "{{targets}}"},
	} {
		if err := validateZAPCommandTemplate(bad); err == nil {
			t.Fatalf("expected error for template %v", bad)
		}
	}
}

// 21. VAPT-ZAP-04: ZAP enforces proxy route-violation monitoring.
func TestZAPAbortsOnPassthroughRoute(t *testing.T) {
	m := loadZAPManifestForTest(t)
	sb := &mockSandbox{}
	monitor := &fakeProxyTrafficMonitor{}
	runner := &mockRunner{
		startHook: func() { monitor.passthrough("TLS passthrough selected") },
	}
	ctrl := NewJobController(sb, runner, NewManifestLoader("../tools"), 18080)
	ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) {
		return m.ImageID + "\n", nil
	}
	if err := ctrl.SetProxyTrafficMonitor(monitor); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.SetProxyCACertPEM(testProxyCACertPEM(t)); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	job, scope := makeZAPTestJobAndScope([]string{"https://example.com"})
	_, err := ctrl.RunJob(context.Background(), job, scope)
	if !errors.Is(err, ErrProxyRouteViolation) {
		t.Fatalf("expected ErrProxyRouteViolation, got %v", err)
	}
	if sb.abortCalled.Load() != 1 || monitor.aborts.Load() != 1 {
		t.Fatalf("expected sandbox and monitor aborts=1, got sb=%d monitor=%d", sb.abortCalled.Load(), monitor.aborts.Load())
	}
}

func TestZAPConfigAllowlist(t *testing.T) {
	m := loadZAPManifestForTest(t)
	if err := validateZAPCommandTemplate(m.CommandTemplate); err != nil {
		t.Fatalf("valid ZAP manifest -z rejected: %v", err)
	}

	for _, tc := range []struct {
		name string
		val  string
	}{
		{"empty", ""},
		{"ajax_spider_enabled", "-config ajaxSpider.enabled=true"},
		{"api_listen_all", "-config api.addrs.addr.name=0.0.0.0"},
		{"api_regex_true", "-config api.addrs.addr.regex=true"},
		{"api_disablekey_false", "-config api.disablekey=false"},
		{"spider_children_over_cap", "-config spider.maxChildren=501"},
		{"spider_children_overflow", "-config spider.maxChildren=18446744073709551617"},
		{"spider_depth_zero", "-config spider.maxDepth=0"},
		{"spider_depth_overflow", "-config spider.maxDepth=18446744073709551617"},
		{"unknown_proxy_chain", "-config connection.proxyChain.enabled=true"},
		{"non_config_token", "-autorun /tmp/plan.yaml"},
		{"duplicate_key", "-config ajaxSpider.enabled=false -config ajaxSpider.enabled=false"},
		{"shell_metachar", "-config ajaxSpider.enabled=false;id"},
		{"odd_tokens", "-config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateZAPConfigArg(tc.val); err == nil {
				t.Fatalf("expected validateZAPConfigArg(%q) to fail", tc.val)
			}
			bad := m
			bad.CommandTemplate = []string{"-t", "{{targets}}", "-z", tc.val}
			if _, err := BuildURLArgv(bad, []string{"https://example.com"}, []uint16{443}, 10); err == nil {
				t.Fatalf("expected BuildURLArgv to reject tampered -z %q", tc.val)
			}
		})
	}
	for _, badTmpl := range [][]string{
		{"-t", "{{targets}}", "-z=-config ajaxSpider.enabled=false"},
		{"-t", "{{targets}}", "-z-config ajaxSpider.enabled=false"},
		{"-t", "{{targets}}", "-z", "-config ajaxSpider.enabled=false", "-z", "-config api.disablekey=true"},
	} {
		if err := validateZAPCommandTemplate(badTmpl); err == nil {
			t.Fatalf("expected validateZAPCommandTemplate(%v) to fail", badTmpl)
		}
	}
}
