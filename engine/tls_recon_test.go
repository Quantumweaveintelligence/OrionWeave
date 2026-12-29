package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

type tlsMockReconRunner struct {
	calls    []string
	handlers map[string]func(targets []ScopedAsset, ports []int) (ReconStepOutput, error)
}

func (r *tlsMockReconRunner) RunStep(_ context.Context, tool string, targets []ScopedAsset, ports []int, _ contracts.ScopeRecord) (ReconStepOutput, error) {
	var vals []string
	for _, t := range targets {
		vals = append(vals, t.Value)
	}
	portSuffix := ""
	if len(ports) > 0 && (tool == "testssl" || tool == "sslyze") {
		portSuffix = fmt.Sprintf(":%v", ports)
	}
	r.calls = append(r.calls, tool+":"+strings.Join(vals, ",")+portSuffix)
	if fn, ok := r.handlers[tool]; ok {
		return fn(targets, ports)
	}
	return ReconStepOutput{}, nil
}

type tlsAllowAllGate struct{}

func (g *tlsAllowAllGate) IsHostAllowed(_ context.Context, _ string, _ contracts.ScopeRecord) (AssetDecision, string) {
	return DecisionAllowed, "allowed"
}
func (g *tlsAllowAllGate) IsURLAllowed(_ context.Context, _ string, _ contracts.ScopeRecord) (AssetDecision, string) {
	return DecisionAllowed, "allowed"
}

func testTLSScope() contracts.ScopeRecord {
	now := time.Now().UTC()
	s := testScope(true)
	s.InScope.Hosts = []string{"example.com"}
	s.InScope.Ports = []int{80, 443}
	s.Limits.MaxRPS = 10
	s.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	s.Limits.Window.End = now.Add(10 * time.Minute).Format(time.RFC3339)
	return s
}

func TestTLSReconRunsOnlyConfirmedTLSPortsAndSkipsCDN(t *testing.T) {
	runner := &tlsMockReconRunner{
		handlers: map[string]func([]ScopedAsset, []int) (ReconStepOutput, error){
			"dnsx": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{
					ResolvedIPs: map[string][]string{"example.com": {"93.184.216.34", "93.184.216.35"}},
				}, nil
			},
			"cdncheck": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{
					SharedCDNs: map[string]bool{"93.184.216.35": true},
				}, nil
			},
			"naabu": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{
					OpenPorts: map[string][]int{"93.184.216.34": {80, 443}},
				}, nil
			},
			"tlsx": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				// Only port 443 is confirmed TLS; port 80 is non-TLS.
				return ReconStepOutput{
					TLSPorts: map[string][]int{"93.184.216.34": {443}},
				}, nil
			},
			"testssl": func(targets []ScopedAsset, _ []int) (ReconStepOutput, error) {
				return ReconStepOutput{Obs: []contracts.Observation{{
					Tool: "testssl", EngineFamily: "testssl-sh", Tier: contracts.TierSafeActive,
					Category: "tls", Target: targets[0].Value, Title: "TLS 1.2", Severity: "info",
					CheckID: "testssl:TLS1_2", EvidenceRef: "e", EvidenceSHA256: strings.Repeat("a", 64),
				}}}, nil
			},
			"sslyze": func(targets []ScopedAsset, _ []int) (ReconStepOutput, error) {
				return ReconStepOutput{Obs: []contracts.Observation{{
					Tool: "sslyze", EngineFamily: "nablac0d3-sslyze", Tier: contracts.TierSafeActive,
					Category: "tls", Target: targets[0].Value, Title: "TLS 1.2", Severity: "info",
					CheckID: "sslyze:protocol:tls_1_2_cipher_suites", EvidenceRef: "e", EvidenceSHA256: strings.Repeat("a", 64),
				}}}, nil
			},
		},
	}

	orch := NewReconOrchestrator(&tlsAllowAllGate{}, runner, ReconConfig{RunID: "run-tls-1"})
	res, err := orch.Run(context.Background(), testTLSScope())
	if err != nil {
		t.Fatalf("ReconOrchestrator.Run: %v", err)
	}
	if res.HasFailedSteps() {
		t.Fatalf("expected no failed steps, got %+v", res.StepResults)
	}
	joined := strings.Join(runner.calls, " | ")
	if !strings.Contains(joined, "testssl:93.184.216.34:[443]") || !strings.Contains(joined, "sslyze:93.184.216.34:[443]") {
		t.Fatalf("expected testssl/sslyze on 93.184.216.34:[443], got calls: %s", joined)
	}
	for _, c := range runner.calls {
		if strings.HasPrefix(c, "testssl:") || strings.HasPrefix(c, "sslyze:") {
			if strings.Contains(c, "80") || strings.Contains(c, "93.184.216.35") {
				t.Fatalf("non-TLS port 80 or CDN IP must not be scanned by TLS tools: %s", c)
			}
		}
	}
	sawNotScanned := false
	for _, s := range res.StepResults {
		if s.Status == "not_scanned" && strings.Contains(s.Detail, "93.184.216.35") {
			sawNotScanned = true
		}
	}
	if !sawNotScanned {
		t.Fatalf("expected not_scanned step result for CDN IP, got %+v", res.StepResults)
	}
}

func TestTLSReconTlsxFailureMarksTLSFailedNotSkipped(t *testing.T) {
	runner := &tlsMockReconRunner{
		handlers: map[string]func([]ScopedAsset, []int) (ReconStepOutput, error){
			"dnsx": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{ResolvedIPs: map[string][]string{"example.com": {"93.184.216.34"}}}, nil
			},
			"cdncheck": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{}, nil
			},
			"tlsx": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{}, errors.New("tlsx timed out")
			},
		},
	}
	orch := NewReconOrchestrator(&tlsAllowAllGate{}, runner, ReconConfig{RunID: "run-tls-fail"})
	res, err := orch.Run(context.Background(), testTLSScope())
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	if !res.HasFailedSteps() {
		t.Fatalf("expected HasFailedSteps=true when tlsx fails, got %+v", res.StepResults)
	}
	for _, s := range res.StepResults {
		if (s.Tool == "testssl" || s.Tool == "sslyze") && s.Status != "failed" {
			t.Fatalf("expected %s status=failed when tlsx fails, got %+v", s.Tool, s)
		}
		if s.Status == "not_scanned" && strings.Contains(s.Detail, "no confirmed TLS port") {
			t.Fatalf("must not report 'no confirmed TLS port' when tlsx failed: %+v", s)
		}
	}
}

func TestTLSReconOneGoodOneBadTargetPreservesGoodAndMarksRunFailed(t *testing.T) {
	runner := &tlsMockReconRunner{
		handlers: map[string]func([]ScopedAsset, []int) (ReconStepOutput, error){
			"dnsx": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{
					ResolvedIPs: map[string][]string{"example.com": {"93.184.216.34", "93.184.216.35"}},
				}, nil
			},
			"cdncheck": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{}, nil
			},
			"tlsx": func([]ScopedAsset, []int) (ReconStepOutput, error) {
				return ReconStepOutput{
					TLSPorts: map[string][]int{"93.184.216.34": {443}, "93.184.216.35": {443}},
				}, nil
			},
			"testssl": func(targets []ScopedAsset, ports []int) (ReconStepOutput, error) {
				if targets[0].Value == "93.184.216.35" {
					return ReconStepOutput{}, errors.New("bad target")
				}
				return ReconStepOutput{Obs: []contracts.Observation{{
					Tool: "testssl", EngineFamily: "testssl-sh", Tier: contracts.TierSafeActive,
					Category: "tls", Target: targets[0].Value, Title: "TLS 1.2", Severity: "info",
					CheckID: "testssl:TLS1_2", EvidenceRef: "e", EvidenceSHA256: strings.Repeat("a", 64),
				}}}, nil
			},
			"sslyze": func(targets []ScopedAsset, _ []int) (ReconStepOutput, error) {
				return ReconStepOutput{}, nil
			},
		},
	}
	orch := NewReconOrchestrator(&tlsAllowAllGate{}, runner, ReconConfig{RunID: "run-tls-partial"})
	res, err := orch.Run(context.Background(), testTLSScope())
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	if len(res.Observations) != 1 || res.Observations[0].Target != "93.184.216.34" {
		t.Fatalf("expected good target observation preserved, got %+v", res.Observations)
	}
	if !res.HasFailedSteps() {
		t.Fatalf("expected HasFailedSteps=true when one target failed, got %+v", res.StepResults)
	}
}

func TestTLSReconPassthroughRejectionsAndTruncatedFailClosed(t *testing.T) {
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("sslyze")
	if err != nil {
		t.Fatalf("load sslyze: %v", err)
	}

	// 1. PassthroughRejections > 0 fails JobController.RunJob.
	sb := &mockSandbox{}
	monitor := &fakeProxyTrafficMonitor{}
	runner := &mockRunner{
		startHook: func() {
			monitor.mu.Lock()
			monitor.stats.PassthroughRejections = 1
			monitor.mu.Unlock()
		},
		waitResult: ContainerResult{ExitCode: 0},
	}
	ctrl := NewJobController(sb, runner, loader, 18080)
	ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) { return m.ImageDigest + "\n", nil }
	if err := ctrl.SetProxyTrafficMonitor(monitor); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	job := contracts.ScanJob{
		Version: "1.0.0", JobID: "job-tls-rej", EngagementID: "eng-1",
		Tool: "sslyze", Tier: contracts.TierSafeActive, ScopeSHA256: strings.Repeat("0", 64),
		PinnedDNS: map[string][]string{}, Targets: []string{"93.184.216.34"},
	}
	if _, err := ctrl.RunJob(context.Background(), job, testTLSScope()); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected passthrough rejection error, got %v", err)
	}

	// 2. Truncated output fails RunStep.
	runnerTrunc := &mockRunner{captureTruncated: true, waitResult: ContainerResult{ExitCode: 0}}
	ctrl2 := NewJobController(&mockSandbox{}, runnerTrunc, loader, 18080)
	ctrl2.inspectImageID = func(_ context.Context, _ string) (string, error) { return m.ImageDigest + "\n", nil }
	_ = ctrl2.Start(context.Background())
	stepRunner := NewControllerReconStepRunner(ctrl2, loader, "tls", nil)
	if _, err := stepRunner.RunStep(context.Background(), "sslyze", []ScopedAsset{{Value: "93.184.216.34"}}, []int{443}, testTLSScope()); !errors.Is(err, ErrStdoutTruncated) {
		t.Fatalf("expected ErrStdoutTruncated, got %v", err)
	}
}

func TestTLSReconJobLevelAdapterFailClosed(t *testing.T) {
	pyBin := os.Getenv("ORIONWEAVE_PYTHON")
	if pyBin == "" {
		pyBin = "python3"
	}
	if err := exec.Command(pyBin, "-c", "import pydantic").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("python3 with pydantic required in CI: %v", err)
		}
		t.Skipf("skipping python adapter subprocess test on local host without pydantic: %v", err)
	}

	loader := NewManifestLoader("../tools")
	mTestssl, err := loader.Load("testssl")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		tool string
		raw  string
	}{
		{"testssl_malformed", "testssl", "{broken"},
		{"testssl_missing_scantime", "testssl", `[{"id":"TLS1_2","ip":"93.184.216.34","severity":"OK","finding":"offered"}]`},
		{"sslyze_missing_target", "sslyze", `{"server_scan_results":[{"server_location":{"hostname":"1.2.3.4","port":443,"ip_address":"1.2.3.4"},"scan_status":"COMPLETED","scan_result":{}}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &mockRunner{waitResult: ContainerResult{ExitCode: 0}, captureData: []byte(tc.raw)}
			ctrl := NewJobController(&mockSandbox{}, runner, loader, 18080)
			ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) { return mTestssl.ImageDigest + "\n", nil }
			if err := ctrl.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			stepRunner := NewControllerReconStepRunner(ctrl, loader, "tls", map[string][]string{})
			stepRunner.AdaptersDir = filepath.Clean("../adapters")
			_, err := stepRunner.RunStep(context.Background(), tc.tool, []ScopedAsset{{Value: "93.184.216.34"}}, []int{443}, testTLSScope())
			if err == nil {
				t.Fatalf("%s: expected fail-closed error, got nil", tc.name)
			}
		})
	}
}

func TestTLSReconScaledTimeoutFromMaxRPS(t *testing.T) {
	m := contracts.ToolManifest{Name: "sslyze", TimeoutSec: 120}
	if _, err := scaledPassthroughTimeout(m, 0); err == nil {
		t.Fatal("expected error for MaxRPS=0")
	}
	if _, err := scaledPassthroughTimeout(m, 0.5); err == nil {
		t.Fatal("expected error for MaxRPS=0.5 (>15m budget)")
	}
	got, err := scaledPassthroughTimeout(m, 5)
	if err != nil {
		t.Fatalf("unexpected error for MaxRPS=5: %v", err)
	}
	if got <= 120*time.Second {
		t.Fatalf("expected scaled timeout > 120s at MaxRPS=5, got %v", got)
	}
}

func TestTLSReconPassthroughRejectionsControlAndFailClosed(t *testing.T) {
	pyBin := os.Getenv("ORIONWEAVE_PYTHON")
	if pyBin == "" {
		pyBin = "python3"
	}
	if err := exec.Command(pyBin, "-c", "import pydantic").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("python3 with pydantic required in CI: %v", err)
		}
		t.Skipf("skipping python adapter subprocess test on local host without pydantic: %v", err)
	}

	loader := NewManifestLoader("../tools")
	mTestssl, err := loader.Load("testssl")
	if err != nil {
		t.Fatal(err)
	}
	validJSON := `[{"id":"TLS1_2","ip":"93.184.216.34","severity":"OK","finding":"offered"},{"id":"scanTime","ip":"93.184.216.34","severity":"INFO","finding":"1"}]`

	for _, tc := range []struct {
		name       string
		rejections uint64
		wantErr    string
	}{
		{"zero_rejections_control_succeeds", 0, ""},
		{"positive_rejections_fails_closed", 1, "passthrough proxy rejected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			monitor := &fakeProxyTrafficMonitor{}
			runner := &mockRunner{
				startHook: func() {
					monitor.mu.Lock()
					monitor.stats.PassthroughRejections = tc.rejections
					monitor.mu.Unlock()
				},
				waitResult:  ContainerResult{ExitCode: 0},
				captureData: []byte(validJSON),
			}
			ctrl := NewJobController(&mockSandbox{}, runner, loader, 18080)
			ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) { return mTestssl.ImageDigest + "\n", nil }
			if err := ctrl.SetProxyTrafficMonitor(monitor); err != nil {
				t.Fatal(err)
			}
			if err := ctrl.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			stepRunner := NewControllerReconStepRunner(ctrl, loader, "tls", map[string][]string{})
			stepRunner.AdaptersDir = filepath.Clean("../adapters")
			out, err := stepRunner.RunStep(context.Background(), "testssl", []ScopedAsset{{Value: "93.184.216.34"}}, []int{443}, testTLSScope())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected zero-rejections control to succeed, got %v", err)
				}
				if len(out.Obs) != 1 {
					t.Fatalf("expected 1 observation from zero-rejections control, got %d", len(out.Obs))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

type preStartWindowRunner struct {
	*mockRunner
	onCreate    func()
	startCalled bool
}

func (r *preStartWindowRunner) Create(ctx context.Context, spec ContainerSpec) (string, error) {
	if r.onCreate != nil {
		r.onCreate()
	}
	return r.mockRunner.Create(ctx, spec)
}

func (r *preStartWindowRunner) Start(ctx context.Context, id string) error {
	r.startCalled = true
	return r.mockRunner.Start(ctx, id)
}

func TestTLSReconWindowShorterThanScaledTimeoutFailsPreLaunch(t *testing.T) {
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("sslyze")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	makeJob := func(id string) contracts.ScanJob {
		return contracts.ScanJob{
			Version: "1.0.0", JobID: id, EngagementID: "eng-1",
			Tool: "sslyze", Tier: contracts.TierSafeActive, ScopeSHA256: strings.Repeat("0", 64),
			PinnedDNS: map[string][]string{}, Targets: []string{"93.184.216.34"},
		}
	}

	t.Run("pre_launch_rejects_before_netns", func(t *testing.T) {
		sb := &mockSandbox{}
		runner := &preStartWindowRunner{mockRunner: &mockRunner{waitResult: ContainerResult{ExitCode: 0}}}
		ctrl := NewJobController(sb, runner, loader, 18080)
		ctrl.nowFn = func() time.Time { return now }
		ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) { return m.ImageDigest + "\n", nil }
		_ = ctrl.Start(context.Background())

		scope := testTLSScope()
		scope.Limits.MaxRPS = 5 // sslyze scaled = 650/5 + 180 = 310s
		scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
		scope.Limits.Window.End = now.Add(60 * time.Second).Format(time.RFC3339)

		if _, err := ctrl.RunJob(context.Background(), makeJob("win-short"), scope); err == nil || !strings.Contains(err.Error(), "scope window remaining") {
			t.Fatalf("expected pre-launch window error, got %v", err)
		}
		if sb.createCalled || runner.startCalled {
			t.Fatalf("expected fail before CreateNetns/Start, got createCalled=%v startCalled=%v", sb.createCalled, runner.startCalled)
		}
	})

	t.Run("pre_start_recheck_aborts_before_start", func(t *testing.T) {
		cur := now
		sb := &mockSandbox{}
		runner := &preStartWindowRunner{
			mockRunner: &mockRunner{waitResult: ContainerResult{ExitCode: 0}},
			onCreate:   func() { cur = cur.Add(30 * time.Second) },
		}
		ctrl := NewJobController(sb, runner, loader, 18080)
		ctrl.nowFn = func() time.Time { return cur }
		ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) { return m.ImageDigest + "\n", nil }
		_ = ctrl.Start(context.Background())

		scope := testTLSScope()
		scope.Limits.MaxRPS = 5 // sslyze scaled = 310s
		scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
		scope.Limits.Window.End = now.Add(320 * time.Second).Format(time.RFC3339) // 320s initially >= 310s, shrinks to 290s < 310s at Create

		if _, err := ctrl.RunJob(context.Background(), makeJob("win-shrink"), scope); err == nil || !strings.Contains(err.Error(), "scope window remaining") {
			t.Fatalf("expected pre-start window error, got %v", err)
		}
		if runner.startCalled {
			t.Fatal("expected Start not to be called when window shrank below scaled timeout")
		}
		if runner.removeCalled.Load() != 1 || sb.teardownCalled.Load() != 1 {
			t.Fatalf("expected container remove and sandbox teardown, got remove=%d teardown=%d", runner.removeCalled.Load(), sb.teardownCalled.Load())
		}
	})

	t.Run("sufficient_window_succeeds", func(t *testing.T) {
		sb := &mockSandbox{}
		runner := &preStartWindowRunner{mockRunner: &mockRunner{waitResult: ContainerResult{ExitCode: 0}}}
		ctrl := NewJobController(sb, runner, loader, 18080)
		ctrl.nowFn = func() time.Time { return now }
		ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) { return m.ImageDigest + "\n", nil }
		_ = ctrl.Start(context.Background())

		scope := testTLSScope()
		scope.Limits.MaxRPS = 5 // scaled = 310s
		scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
		scope.Limits.Window.End = now.Add(400 * time.Second).Format(time.RFC3339)

		if _, err := ctrl.RunJob(context.Background(), makeJob("win-ok"), scope); err != nil {
			t.Fatalf("expected sufficient window to succeed, got %v", err)
		}
		if !runner.startCalled {
			t.Fatal("expected Start to be called")
		}
	})
}

func TestControllerClearProxyRejectsActiveJob(t *testing.T) {
	ctrl := NewJobController(&mockSandbox{}, &mockRunner{}, NewManifestLoader("../tools"), 18080)
	_ = ctrl.SetProxyTrafficMonitor(&fakeProxyTrafficMonitor{})
	_ = ctrl.SetProxyCACertPEM(testProxyCACertPEM(t))
	if err := ctrl.ClearProxy(); err != nil {
		t.Fatalf("ClearProxy when idle: %v", err)
	}
	ctrl.mu.Lock()
	ctrl.activeID = "active-job"
	ctrl.mu.Unlock()
	if err := ctrl.ClearProxy(); err == nil || !strings.Contains(err.Error(), "active") {
		t.Fatalf("expected active-job error from ClearProxy, got %v", err)
	}
}
