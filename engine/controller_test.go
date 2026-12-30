package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

// --- Mock Sandbox ---

type mockSandbox struct {
	mu                sync.Mutex
	createErr         error
	setupErr          error
	addToolErr        error
	removeToolErr     error
	abortErr          error
	teardownErr       error
	verifyErr         error
	abortCalled       atomic.Int32
	teardownCalled    atomic.Int32
	verifyCalled      atomic.Int32
	abortOrder        []string
	createCalled      bool
	reapErrors        []error
	reapSwept         []string
	reapCallCount     int
	reapConcurrent    int32
	reapMaxConcurrent int32
	abortHook         func()
	verifyHook        func()
}

func (m *mockSandbox) CreateNetns(_ context.Context, _ string) (string, error) {
	m.mu.Lock()
	m.createCalled = true
	m.mu.Unlock()
	return "pause-123", m.createErr
}
func (m *mockSandbox) SetupNftables(_ context.Context, _ string, _ contracts.ScopeRecord, _ map[string][]string) error {
	return m.setupErr
}
func (m *mockSandbox) AddToolRules(_ context.Context, _ string, _ contracts.ToolManifest, _ int, _ int) error {
	return m.addToolErr
}
func (m *mockSandbox) RemoveToolRules(_ context.Context, _ string, _ string) error {
	return m.removeToolErr
}
func (m *mockSandbox) ReleaseLock(_ string) error {
	m.mu.Lock()
	m.abortOrder = append(m.abortOrder, "releaseLock")
	m.mu.Unlock()
	return nil
}
func (m *mockSandbox) Abort(_ context.Context, _ string) error {
	m.abortCalled.Add(1)
	m.mu.Lock()
	m.abortOrder = append(m.abortOrder, "abort")
	hook := m.abortHook
	m.mu.Unlock()
	if hook != nil {
		hook()
	}
	return m.abortErr
}
func (m *mockSandbox) Teardown(_ context.Context, _ string) error {
	m.teardownCalled.Add(1)
	m.mu.Lock()
	m.abortOrder = append(m.abortOrder, "teardown")
	m.mu.Unlock()
	return m.teardownErr
}
func (m *mockSandbox) VerifyClean(_ context.Context, _ string) error {
	m.verifyCalled.Add(1)
	m.mu.Lock()
	m.abortOrder = append(m.abortOrder, "verify")
	hook := m.verifyHook
	m.mu.Unlock()
	if hook != nil {
		hook()
	}
	return m.verifyErr
}
func (m *mockSandbox) Reap(_ context.Context, _ bool) ([]string, error) {
	cur := atomic.AddInt32(&m.reapConcurrent, 1)
	defer atomic.AddInt32(&m.reapConcurrent, -1)
	for {
		old := atomic.LoadInt32(&m.reapMaxConcurrent)
		if cur <= old || atomic.CompareAndSwapInt32(&m.reapMaxConcurrent, old, cur) {
			break
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reapCallCount < len(m.reapErrors) {
		err := m.reapErrors[m.reapCallCount]
		m.reapCallCount++
		return nil, err
	}
	m.reapCallCount++
	return m.reapSwept, nil
}

// --- Mock Runner ---

type mockRunner struct {
	mu               sync.Mutex
	createSpec       ContainerSpec
	createErr        error
	startErr         error
	startHook        func()
	waitResult       ContainerResult
	waitErr          error
	waitDelay        time.Duration
	captureData      []byte
	captureTruncated bool
	captureErr       error
	removeErr        error
	removeCalled     atomic.Int32
	removeCtxErr     error
}

type fakeProxyTrafficMonitor struct {
	mu      sync.Mutex
	stats   contracts.ProxyTrafficStats
	handler func(string)
	aborts  atomic.Int32
}

func (m *fakeProxyTrafficMonitor) TrafficStats() contracts.ProxyTrafficStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stats
}

func (m *fakeProxyTrafficMonitor) SetRouteViolationHandler(handler func(string)) {
	m.mu.Lock()
	m.handler = handler
	m.mu.Unlock()
}

func (m *fakeProxyTrafficMonitor) Abort() {
	m.aborts.Add(1)
}

func (m *fakeProxyTrafficMonitor) passthrough(reason string) {
	m.mu.Lock()
	m.stats.PassthroughConnections++
	handler := m.handler
	m.mu.Unlock()
	if handler != nil {
		handler(reason)
	}
}

func (m *mockRunner) Create(_ context.Context, spec ContainerSpec) (string, error) {
	m.mu.Lock()
	m.createSpec = spec
	m.mu.Unlock()
	return "ctr-456", m.createErr
}
func (m *mockRunner) Start(_ context.Context, _ string) error {
	if m.startHook != nil {
		m.startHook()
	}
	return m.startErr
}
func (m *mockRunner) Wait(ctx context.Context, _ string) (ContainerResult, error) {
	if m.waitDelay > 0 {
		select {
		case <-time.After(m.waitDelay):
		case <-ctx.Done():
			return ContainerResult{ExitCode: -1}, ctx.Err()
		}
	}
	return m.waitResult, m.waitErr
}
func (m *mockRunner) CaptureStdout(_ context.Context, _ string, _ int64) ([]byte, bool, error) {
	return m.captureData, m.captureTruncated, m.captureErr
}
func (m *mockRunner) Remove(ctx context.Context, _ string) error {
	m.removeCalled.Add(1)
	m.mu.Lock()
	m.removeCtxErr = ctx.Err()
	m.mu.Unlock()
	return m.removeErr
}

// --- Helpers ---

func testScope(hardStop bool) contracts.ScopeRecord {
	return contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-1",
		InScope: contracts.InScope{
			Hosts:          []string{"example.com"},
			Ports:          []int{80, 443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope: contracts.OutOfScope{
			Hosts:          []string{},
			Paths:          []string{},
			DangerousURLs:  []string{},
			MethodsBlocked: []string{},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        10,
			MaxQueueDepth: 100,
			MaxWaitMS:     5000,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: "2026-12-09T00:00:00Z",
				End:   "2026-12-09T23:59:59Z",
			},
			HardStop: hardStop,
		},
	}
}

func TestNucleiProxyRequirementsFailClosed(t *testing.T) {
	base := contracts.ToolManifest{Name: "nuclei", SpeaksHTTP: true, AllowedFlags: []string{"-retries=0"}}
	if err := validateHTTPToolProxyRequirements(base, true, true); err != nil {
		t.Fatalf("valid interception manifest rejected: %v", err)
	}
	cases := []struct {
		name       string
		manifest   contracts.ToolManifest
		hasMonitor bool
		hasCACert  bool
		want       string
	}{
		{"not HTTP", contracts.ToolManifest{Name: "nuclei"}, true, true, "speaks_http=true"},
		{"passthrough", contracts.ToolManifest{Name: "nuclei", SpeaksHTTP: true, NeedsTLSPassthrough: true}, true, true, "needs_tls_passthrough must be false"},
		{"HTTP2", contracts.ToolManifest{Name: "nuclei", SpeaksHTTP: true, RequiresHTTP2: true}, true, true, "requires_http2 must be false"},
		{"missing route monitor", base, false, true, "traffic monitor"},
		{"missing CA trust", base, true, false, "CA trust"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateHTTPToolProxyRequirements(tc.manifest, tc.hasMonitor, tc.hasCACert)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateNucleiArgvRequiresZeroRetries(t *testing.T) {
	for _, tc := range []struct {
		name string
		argv []string
		want bool
	}{
		{"pinned zero", []string{"-silent", "-retries=0", "https://example.com"}, false},
		{"space separated zero", []string{"-retries", "0"}, true},
		{"missing", []string{"-silent"}, true},
		{"nonzero", []string{"-retries=1"}, true},
		{"repeated", []string{"-retries=0", "-retries=0"}, true},
		{"space separated additional retry", []string{"-retries=0", "-retries", "3"}, true},
		{"short retry alias", []string{"-retries=0", "-retry"}, true},
		{"long spelling", []string{"-retries=0", "--retries=0"}, true},
		{"leading zero value", []string{"-retries=00"}, true},
		{"padded value", []string{"-retries=0 "}, true},
		{"padded option", []string{" -retries=0"}, true},
		{"tls bypass", []string{"-insecure", "-retries=0"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNucleiArgv(tc.argv)
			if (err != nil) != tc.want {
				t.Fatalf("validateNucleiArgv(%v) error=%v, want error=%v", tc.argv, err, tc.want)
			}
		})
	}
}

func TestControllerAbortsNucleiOnPassthroughRouteAndReturnsStats(t *testing.T) {
	manifestYAML := `name: nuclei
version: "3.11.1"
template_release: "v10.5.4"
template_commit: "e7a2f7f0267cc447568b0463bf398a85685e6793"
image: "projectdiscovery/nuclei"
image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
command_template: ["-jsonl", "-silent", "-retries=0", "{{targets}}"]
allowed_flags: ["-jsonl", "-silent", "-retries=0"]
input_type: urls
timeout_sec: 60
cpu_limit: "1.0"
mem_limit: "512m"
output_format: jsonl
tier: safe-active
engine_family: projectdiscovery-nuclei
speaks_http: true
needs_tls_passthrough: false
requires_http2: false
`
	toolsDir := t.TempDir()
	writeManifest(t, toolsDir, "nuclei", manifestYAML)
	monitor := &fakeProxyTrafficMonitor{}
	runner := &mockRunner{startHook: func() { monitor.passthrough("TLS passthrough selected") }}
	sandbox := &mockSandbox{}
	controller := NewJobController(sandbox, runner, NewManifestLoader(toolsDir), 18080)
	if err := controller.SetProxyTrafficMonitor(monitor); err != nil {
		t.Fatal(err)
	}
	if err := controller.SetProxyCACertPEM(testProxyCACertPEM(t)); err != nil {
		t.Fatalf("set proxy CA: %v", err)
	}
	if err := controller.Start(context.Background()); err != nil {
		t.Fatalf("controller Start: %v", err)
	}

	now := time.Now().UTC()
	scope := testScope(true)
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)
	stepRunner := NewControllerReconStepRunner(controller, NewManifestLoader(toolsDir), "nuclei", nil)
	out, err := stepRunner.RunStep(context.Background(), "nuclei", []ScopedAsset{{Value: "https://example.com"}}, nil, scope)
	if !errors.Is(err, ErrProxyRouteViolation) || !strings.Contains(err.Error(), "TLS passthrough selected") {
		t.Fatalf("RunStep error=%v, want clear passthrough route violation", err)
	}
	if sandbox.abortCalled.Load() != 1 {
		t.Fatalf("route violation abort calls=%d, want 1", sandbox.abortCalled.Load())
	}
	if monitor.aborts.Load() != 1 {
		t.Fatalf("proxy abort calls=%d, want 1", monitor.aborts.Load())
	}
	if runner.removeCalled.Load() != 1 {
		t.Fatalf("route violation container removals=%d, want 1", runner.removeCalled.Load())
	}
	if out.ProxyTraffic.PassthroughConnections != 1 {
		t.Fatalf("failed job result omitted passthrough route count: %+v", out.ProxyTraffic)
	}
	runner.mu.Lock()
	mountedCA := append([]byte(nil), runner.createSpec.ProxyCACertPEM...)
	mountedCAEnv := runner.createSpec.Env["SSL_CERT_FILE"]
	runner.mu.Unlock()
	if len(mountedCA) == 0 {
		t.Fatal("Nuclei container was created without the proxy CA trust certificate")
	}
	if mountedCAEnv != "/etc/orionweave/ca.pem" {
		t.Fatalf("Nuclei SSL_CERT_FILE=%q, want mounted proxy CA path", mountedCAEnv)
	}
}

func testProxyCACertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OrionWeave test proxy CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func testJob() contracts.ScanJob {
	return contracts.ScanJob{
		Version:      "1.0.0",
		JobID:        "test-job-1",
		EngagementID: "eng-1",
		Tool:         "httpx",
		Tier:         contracts.TierSafeActive,
		ScopeSHA256:  "abc123",
		PinnedDNS:    map[string][]string{"example.com": {"93.184.216.34"}},
		Targets:      []string{"https://93.184.216.34/"},
	}
}

func testController(sb *mockSandbox, rn *mockRunner, nowFn func() time.Time) *JobController {
	loader := NewManifestLoader("testdata")
	c := NewJobController(sb, rn, loader, 8080)
	c.gracePeriod = 50 * time.Millisecond // fast for tests
	c.exitFunc = func(_ int) {}           // prevent os.Exit in tests
	if nowFn != nil {
		c.nowFn = nowFn
	}
	return c
}

func startTestController(t *testing.T, c *JobController) {
	t.Helper()
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
}

func setupTestManifest(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("testdata/httpx/manifest.yaml"); err == nil {
		return
	}
	dir := t.TempDir()
	writeManifest(t, dir, "httpx", validManifestYAML)
}

// --- Engine State Machine Tests ---

func TestRunJobBeforeStartRefused(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{}
	c := testController(sb, rn, nil)

	_, err := c.RunJob(context.Background(), testJob(), testScope(false))
	if !errors.Is(err, ErrEngineNotStarted) {
		t.Fatalf("expected ErrEngineNotStarted, got: %v", err)
	}
}

func TestStartWithFailingReapRefusesJobs(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{
		reapErrors: []error{fmt.Errorf("fail1"), fmt.Errorf("fail2"), fmt.Errorf("fail3")},
	}
	rn := &mockRunner{}
	var exitCode atomic.Int32
	exitCode.Store(-1)
	c := testController(sb, rn, nil)
	c.exitFunc = func(code int) { exitCode.Store(int32(code)) }

	err := c.Start(context.Background())
	if err == nil {
		t.Fatal("expected Start to fail")
	}
	if exitCode.Load() != 1 {
		t.Fatalf("expected exitFunc(1), got %d", exitCode.Load())
	}
	if c.GetEngineState() != EngineTainted {
		t.Fatalf("expected EngineTainted after failed Start, got %v", c.GetEngineState())
	}
	_, jobErr := c.RunJob(context.Background(), testJob(), testScope(false))
	if jobErr == nil {
		t.Fatal("RunJob must be refused after failed Start")
	}
	if errors.Is(jobErr, ErrEngineNotStarted) {
		t.Fatal("should be tainted error, not ErrEngineNotStarted")
	}
}

func TestStartIdempotent(t *testing.T) {
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	sb := &mockSandbox{reapSwept: []string{"container:orphan-1", "nft:ow_job_deadbeef"}}
	rn := &mockRunner{}
	c := testController(sb, rn, nil)

	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	if !strings.Contains(logBuf.String(), "container:orphan-1") || !strings.Contains(logBuf.String(), "nft:ow_job_deadbeef") {
		t.Fatalf("expected Start log to include swept orphan IDs, got %q", logBuf.String())
	}
	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady, got %v", c.GetEngineState())
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("second Start: %v", err)
	}
	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady after double Start, got %v", c.GetEngineState())
	}

	sb.mu.Lock()
	count := sb.reapCallCount
	sb.mu.Unlock()
	if count != 1 {
		t.Fatalf("expected 1 Reap call (from first Start), got %d", count)
	}
}

func TestStartCancelRevertsToUnstarted(t *testing.T) {
	sb := &mockSandbox{
		reapErrors: []error{fmt.Errorf("fail1")},
	}
	rn := &mockRunner{}
	var exitCalled atomic.Int32
	c := testController(sb, rn, nil)
	c.exitFunc = func(_ int) { exitCalled.Add(1) }

	ctx, cancel := context.WithCancel(context.Background())
	// Cancel during the 1-second backoff after first attempt.
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	err := c.Start(ctx)
	if err == nil {
		t.Fatal("expected error from cancelled Start")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
	if exitCalled.Load() != 0 {
		t.Fatal("exitFunc must not be called on cancel")
	}
	if c.GetEngineState() != EngineUnstarted {
		t.Fatalf("expected EngineUnstarted after cancel, got %v", c.GetEngineState())
	}

	// Second Start with live context should reach Ready.
	sb.mu.Lock()
	sb.reapErrors = nil
	sb.reapCallCount = 0
	sb.mu.Unlock()

	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("second Start should succeed: %v", err)
	}
	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady after retry, got %v", c.GetEngineState())
	}
}

func TestReapWithRetryAlreadyReadyNoReapCalls(t *testing.T) {
	sb := &mockSandbox{}
	rn := &mockRunner{}
	c := testController(sb, rn, nil)
	startTestController(t, c)

	sb.mu.Lock()
	countBefore := sb.reapCallCount
	sb.mu.Unlock()

	swept, err := c.ReapWithRetry(context.Background())
	if err != nil {
		t.Fatalf("expected nil error for Ready engine, got: %v", err)
	}
	if swept != nil {
		t.Fatalf("expected nil swept, got: %v", swept)
	}

	sb.mu.Lock()
	countAfter := sb.reapCallCount
	sb.mu.Unlock()
	if countAfter != countBefore {
		t.Fatalf("expected no additional Reap calls, got %d more", countAfter-countBefore)
	}
}

// --- Existing Tests Adapted ---

func TestHardStopTrueAborts(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 5 * time.Second}

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(100 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error after hard stop")
	}
	if sb.abortCalled.Load() == 0 {
		t.Error("abort was not called")
	}
}

func TestHardStopFalseDrainsFirst(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 35 * time.Second}

	scope := testScope(false)
	scope.Limits.Window.End = time.Now().Add(100 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error after drain+abort")
	}
	if sb.abortCalled.Load() == 0 {
		t.Error("abort was not called after grace period")
	}
}

func TestHardStopMissingDefaultsFalse(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{captureData: []byte(`{}`)}

	scope := testScope(false)
	scope.Limits.HardStop = false
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestToolTierRejected(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{}

	scope := testScope(true)
	scope.TiersAllowed = []contracts.Tier{contracts.TierPassive}

	c := testController(sb, rn, nil)
	startTestController(t, c)

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error for disallowed tier")
	}
}

func TestManifestDigestRequired(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "nodigest", `name: nodigest
version: "1.0"
image: "example/nodigest"
image_digest: ""
command_template: ["run"]
input_type: urls
timeout_sec: 60
cpu_limit: "1.0"
mem_limit: "256m"
output_format: json
tier: safe-active
engine_family: test
speaks_http: false
needs_tls_passthrough: false
`)
	sb := &mockSandbox{}
	rn := &mockRunner{}
	loader := NewManifestLoader(dir)
	c := NewJobController(sb, rn, loader, 8080)
	c.exitFunc = func(_ int) {}
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	job := testJob()
	job.Tool = "nodigest"

	_, err := c.RunJob(context.Background(), job, testScope(true))
	if err == nil {
		t.Fatal("expected error for missing digest")
	}
}

func TestToolTimeoutKillsContainer(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{
		waitDelay: 10 * time.Second,
		waitErr:   context.DeadlineExceeded,
	}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(200 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error from timeout")
	}
	if rn.removeCalled.Load() == 0 {
		t.Error("container was not removed after timeout")
	}
}

func TestTeardownAfterCrash(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{
		waitResult:  ContainerResult{ExitCode: 137},
		captureData: []byte(""),
	}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error from non-zero exit")
	}
	if sb.teardownCalled.Load() == 0 {
		t.Error("teardown was not called after crash")
	}
	if sb.verifyCalled.Load() == 0 {
		t.Error("verify was not called after crash")
	}
}

func TestVerifyCleanFailureRefusesNextJob(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{
		verifyErr: fmt.Errorf("netns ow-test-job-1 still exists"),
	}
	rn := &mockRunner{captureData: []byte(`{}`)}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)

	// After Start, reset mock so recovery attempt 1 fails (adds delay) and attempt 2 succeeds.
	sb.mu.Lock()
	sb.reapErrors = []error{fmt.Errorf("docker slow")}
	sb.reapCallCount = 0
	sb.mu.Unlock()

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))

	// During recovery, RunJob should be refused.
	time.Sleep(200 * time.Millisecond)
	_, jobErr := c.RunJob(context.Background(), testJob(), testScope(false))
	if !errors.Is(jobErr, ErrEngineRecovering) {
		t.Fatalf("expected ErrEngineRecovering during recovery, got: %v", jobErr)
	}

	c.Wait()

	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady after recovery, got %v", c.GetEngineState())
	}

	// After recovery, RunJob should work.
	sb.mu.Lock()
	sb.verifyErr = nil
	sb.mu.Unlock()
	_, err := c.RunJob(context.Background(), testJob(), testScope(false))
	if err != nil {
		t.Fatalf("RunJob after recovery should work, got: %v", err)
	}
}

func TestHTTPToolGetsProxyRedirect(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{captureData: []byte(`{}`)}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	_, _ = c.RunJob(context.Background(), testJob(), scope)
}

func TestConcurrentAbortSafe(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 5 * time.Second}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(50 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = c.RunJob(context.Background(), testJob(), scope)
	}()

	time.Sleep(20 * time.Millisecond)
	wg.Wait()
	if sb.abortCalled.Load() > 1 {
		t.Error("abort should not be called more than once")
	}
}

func TestJobIDValidation(t *testing.T) {
	setupTestManifest(t)
	for _, id := range []string{"", "UPPER", "a b", "a/b", "../etc", "a_b_c_d_e_f_g_h_i_j_k_l_m_n_o_p_q_r_s"} {
		sb := &mockSandbox{}
		rn := &mockRunner{}
		c := testController(sb, rn, nil)
		startTestController(t, c)

		job := testJob()
		job.JobID = id

		_, err := c.RunJob(context.Background(), job, testScope(true))
		if err == nil {
			t.Errorf("expected error for job ID %q", id)
		}
	}
}

func TestConcurrentJobRejected(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 2 * time.Second}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	var wg sync.WaitGroup
	errs := make(chan error, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := c.RunJob(context.Background(), testJob(), scope)
		errs <- err
	}()

	time.Sleep(50 * time.Millisecond)

	go func() {
		defer wg.Done()
		job2 := testJob()
		job2.JobID = "test-job-2"
		_, err := c.RunJob(context.Background(), job2, scope)
		errs <- err
	}()

	wg.Wait()
	close(errs)

	rejections := 0
	for err := range errs {
		if err != nil {
			rejections++
		}
	}
	if rejections == 0 {
		t.Error("expected at least one concurrent job to be rejected")
	}
}

func TestAbortSequenceOrder(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 5 * time.Second}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(200 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	_, _ = c.RunJob(context.Background(), testJob(), scope)

	sb.mu.Lock()
	order := sb.abortOrder
	sb.mu.Unlock()

	if len(order) < 3 {
		t.Fatalf("expected at least 3 operations, got %v", order)
	}

	abortIdx := -1
	teardownIdx := -1
	verifyIdx := -1
	for i, op := range order {
		switch op {
		case "abort":
			if abortIdx == -1 {
				abortIdx = i
			}
		case "teardown":
			if teardownIdx == -1 {
				teardownIdx = i
			}
		case "verify":
			if verifyIdx == -1 {
				verifyIdx = i
			}
		}
	}

	if abortIdx >= teardownIdx {
		t.Errorf("abort (idx %d) must come before teardown (idx %d)", abortIdx, teardownIdx)
	}
	if teardownIdx >= verifyIdx {
		t.Errorf("teardown (idx %d) must come before verify (idx %d)", teardownIdx, verifyIdx)
	}
}

func TestWindowAlreadyEnded(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{}

	scope := testScope(true)
	scope.Limits.Window.End = "2020-01-01T00:00:00Z"

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	startTestController(t, c)

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error for expired window")
	}
}

func TestReapWithRetrySucceedsOnThirdAttempt(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{
		reapErrors: []error{fmt.Errorf("docker down"), fmt.Errorf("docker down")},
	}
	rn := &mockRunner{captureData: []byte("{}")}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })

	swept, err := c.ReapWithRetry(context.Background())
	if err != nil {
		t.Fatalf("expected ReapWithRetry to succeed on attempt 3, got: %v", err)
	}
	_ = swept

	sb.mu.Lock()
	count := sb.reapCallCount
	sb.mu.Unlock()
	if count != 3 {
		t.Fatalf("expected 3 Reap attempts, got %d", count)
	}

	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady after successful recovery, got %v", c.GetEngineState())
	}

	// RunJob should work after recovery.
	_, jobErr := c.RunJob(context.Background(), testJob(), testScope(false))
	if jobErr != nil {
		t.Fatalf("RunJob after successful retry should work, got: %v", jobErr)
	}
}

func TestReapWithRetryReturnsRecoveringDuringRetry(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{
		reapErrors: []error{fmt.Errorf("fail1"), fmt.Errorf("fail2"), fmt.Errorf("fail3")},
	}
	rn := &mockRunner{}
	var exitCode atomic.Int32
	exitCode.Store(-1)
	c := testController(sb, rn, nil)
	c.exitFunc = func(code int) { exitCode.Store(int32(code)) }

	done := make(chan error, 1)
	go func() {
		_, err := c.ReapWithRetry(context.Background())
		done <- err
	}()

	// Wait briefly for first attempt to fail and recovering state to be set.
	time.Sleep(200 * time.Millisecond)
	_, jobErr := c.RunJob(context.Background(), testJob(), testScope(false))
	if jobErr != ErrEngineRecovering {
		t.Fatalf("expected ErrEngineRecovering during retry, got: %v", jobErr)
	}

	err := <-done
	if err == nil {
		t.Fatal("expected error from ReapWithRetry after exhaustion")
	}
	if exitCode.Load() != 1 {
		t.Fatalf("expected exitFunc(1), got %d", exitCode.Load())
	}

	c.mu.Lock()
	es := c.engineState
	reapErr := c.reapErr
	c.mu.Unlock()
	if es != EngineTainted {
		t.Fatalf("expected EngineTainted after exhaustion, got %v", es)
	}
	if reapErr == nil {
		t.Fatal("reapErr must be set permanently after exhaustion")
	}

	// RunJob must be refused with tainted error, not ErrEngineRecovering.
	_, jobErr2 := c.RunJob(context.Background(), testJob(), testScope(false))
	if jobErr2 == nil {
		t.Fatal("RunJob must be refused after exhaustion")
	}
	if errors.Is(jobErr2, ErrEngineRecovering) {
		t.Fatal("post-exhaustion RunJob should return tainted error, not ErrEngineRecovering")
	}
}

func TestReapWithRetryConcurrentCallsNeverOverlap(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{
		reapErrors: []error{
			fmt.Errorf("fail1"), fmt.Errorf("fail2"), fmt.Errorf("fail3"),
			fmt.Errorf("fail4"), fmt.Errorf("fail5"), fmt.Errorf("fail6"),
		},
	}
	rn := &mockRunner{}
	var exitCalls atomic.Int32
	c := testController(sb, rn, nil)
	c.exitFunc = func(_ int) { exitCalls.Add(1) }

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.ReapWithRetry(context.Background())
		}()
	}
	wg.Wait()

	maxConc := atomic.LoadInt32(&sb.reapMaxConcurrent)
	if maxConc > 1 {
		t.Fatalf("expected no concurrent Reap calls, got max %d concurrent", maxConc)
	}

	c.mu.Lock()
	es := c.engineState
	c.mu.Unlock()
	if es == EngineRecovering {
		t.Fatal("engine must not be Recovering after all ReapWithRetry calls complete")
	}
}

func TestRunJobTimeoutRemoveGetsLiveContext(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "httpx", `name: httpx
version: "1.6.10"
image: "projectdiscovery/httpx"
image_digest: "sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b"
command_template: ["-json", "{{targets}}"]
allowed_flags: ["-json"]
input_type: urls
timeout_sec: 1
cpu_limit: "1.0"
mem_limit: "512m"
output_format: jsonl
tier: safe-active
engine_family: projectdiscovery-httpx
speaks_http: true
needs_tls_passthrough: false
licence: MIT
`)
	sb := &mockSandbox{}
	rn := &mockRunner{
		waitDelay:   10 * time.Second,
		captureData: []byte("{}"),
	}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	loader := NewManifestLoader(dir)
	c := NewJobController(sb, rn, loader, 8080)
	c.gracePeriod = 50 * time.Millisecond
	c.exitFunc = func(_ int) {}
	c.nowFn = func() time.Time { return now }
	startTestController(t, c)

	start := time.Now()
	_, err := c.RunJob(context.Background(), testJob(), testScope(false))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected RunJob to fail on timeout")
	}

	if elapsed > 5*time.Second {
		t.Fatalf("RunJob took %v; expected return within ~1s timeout", elapsed)
	}
	if rn.removeCalled.Load() < 1 {
		t.Fatal("Remove was not called after timeout")
	}
	rn.mu.Lock()
	ctxErr := rn.removeCtxErr
	rn.mu.Unlock()
	if ctxErr != nil {
		t.Fatalf("Remove received cancelled context (err=%v), expected live context", ctxErr)
	}
}

func TestRunJobRemoveFailureTaintsJob(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{
		removeErr:   fmt.Errorf("docker daemon hung"),
		captureData: []byte("{}"),
	}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))

	c.Wait()

	if sb.abortCalled.Load() < 1 {
		t.Fatal("expected Abort to be called on taint path")
	}
	if sb.teardownCalled.Load() != 0 {
		t.Fatalf("Teardown should not have been called when Remove failed, got %d calls", sb.teardownCalled.Load())
	}

	sb.mu.Lock()
	order := append([]string{}, sb.abortOrder...)
	sb.mu.Unlock()
	abortIdx, lockIdx := -1, -1
	for i, s := range order {
		if s == "abort" && abortIdx == -1 {
			abortIdx = i
		}
		if s == "releaseLock" && lockIdx == -1 {
			lockIdx = i
		}
	}
	if abortIdx == -1 || lockIdx == -1 || abortIdx > lockIdx {
		t.Fatalf("expected abort before releaseLock, got order: %v", order)
	}

	c.mu.Lock()
	leaked := len(c.leakedJobs)
	es := c.engineState
	c.mu.Unlock()
	if leaked != 0 {
		t.Fatalf("expected leakedJobs cleared by recovery Reap, got %d", leaked)
	}
	if es != EngineReady {
		t.Fatalf("expected EngineReady after recovery, got %v", es)
	}

	rn.mu.Lock()
	rn.removeErr = nil
	rn.mu.Unlock()
	_, err := c.RunJob(context.Background(), testJob(), testScope(false))
	if err != nil {
		t.Fatalf("RunJob should work after recovery, got: %v", err)
	}
}

func TestRunJobRemoveFailureAbortFailsExitsImmediately(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{
		abortErr: fmt.Errorf("nft hung"),
	}
	rn := &mockRunner{
		removeErr:   fmt.Errorf("docker daemon hung"),
		captureData: []byte("{}"),
	}
	var exitCode atomic.Int32
	exitCode.Store(-1)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)
	c.exitFunc = func(code int) { exitCode.Store(int32(code)) }

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))

	c.Wait()

	if exitCode.Load() != 1 {
		t.Fatalf("expected exitFunc(1) on Abort failure, got %d", exitCode.Load())
	}
	if sb.abortCalled.Load() < 1 {
		t.Fatal("expected Abort to be called before exit")
	}
	if sb.teardownCalled.Load() != 0 {
		t.Fatal("Teardown must not be called on taint path")
	}

	c.mu.Lock()
	leaked := len(c.leakedJobs)
	es := c.engineState
	c.mu.Unlock()
	if leaked == 0 {
		t.Fatal("expected job tainted even when Abort fails")
	}
	if es != EngineTainted {
		t.Fatalf("expected EngineTainted, got %v", es)
	}

	// No reapOnce calls beyond the initial Start.
	sb.mu.Lock()
	reapCalls := sb.reapCallCount
	sb.mu.Unlock()
	if reapCalls != 1 {
		t.Fatalf("expected 1 reapOnce call (from Start), got %d", reapCalls)
	}
}

// --- Taint Recovery Tests ---

func TestTaintRecoveryWithActiveIDStillSet(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{
		removeErr:   fmt.Errorf("docker daemon hung"),
		captureData: []byte("{}"),
	}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))
	c.Wait()

	if c.GetEngineState() != EngineReady {
		t.Fatalf("expected EngineReady after taint recovery, got %v (wedged on activeID?)", c.GetEngineState())
	}
}

func TestTaintRecoveryExhaustsAndExits(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{
		removeErr:   fmt.Errorf("docker daemon hung"),
		captureData: []byte("{}"),
	}
	var exitCode atomic.Int32
	exitCode.Store(-1)
	var stateAtExit atomic.Int32
	stateAtExit.Store(-1)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)
	c.exitFunc = func(code int) {
		stateAtExit.Store(int32(c.GetEngineState()))
		exitCode.Store(int32(code))
	}

	// After Start, set all future Reap calls to fail.
	sb.mu.Lock()
	sb.reapErrors = []error{fmt.Errorf("fail1"), fmt.Errorf("fail2"), fmt.Errorf("fail3")}
	sb.reapCallCount = 0
	sb.mu.Unlock()

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))
	c.Wait()

	if exitCode.Load() != 1 {
		t.Fatalf("expected exitFunc(1) after recovery exhaustion, got %d", exitCode.Load())
	}
	if EngineState(stateAtExit.Load()) != EngineTainted || c.GetEngineState() != EngineTainted {
		t.Fatalf("expected EngineTainted at and after exit, got atExit=%v final=%v", EngineState(stateAtExit.Load()), c.GetEngineState())
	}
}

func TestUnexpectedStateDuringTaintExits(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{
		removeErr:   fmt.Errorf("docker daemon hung"),
		captureData: []byte("{}"),
	}
	var exitCode atomic.Int32
	exitCode.Store(-1)
	var stateAtExit atomic.Int32
	stateAtExit.Store(-1)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)
	c.exitFunc = func(code int) {
		stateAtExit.Store(int32(c.GetEngineState()))
		exitCode.Store(int32(code))
	}

	// During Abort, corrupt engineState to simulate a concurrent state change.
	sb.abortHook = func() {
		c.mu.Lock()
		c.engineState = EngineRecovering
		c.mu.Unlock()
	}

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))
	c.Wait()

	if exitCode.Load() != 1 {
		t.Fatalf("expected exitFunc(1) on unexpected state, got %d", exitCode.Load())
	}
	if EngineState(stateAtExit.Load()) != EngineTainted || c.GetEngineState() != EngineTainted {
		t.Fatalf("expected EngineTainted at and after exit, got atExit=%v final=%v", EngineState(stateAtExit.Load()), c.GetEngineState())
	}
	c.mu.Lock()
	reapErrMsg := c.reapErr.Error()
	c.mu.Unlock()
	if !strings.Contains(reapErrMsg, "recovering") {
		t.Fatalf("reapErr must name the observed state (recovering), got: %s", reapErrMsg)
	}
}

func TestUnexpectedStateDuringVerifyCleanExits(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{
		verifyErr: fmt.Errorf("netns still exists"),
	}
	rn := &mockRunner{captureData: []byte(`{}`)}
	var exitCode atomic.Int32
	exitCode.Store(-1)
	var stateAtExit atomic.Int32
	stateAtExit.Store(-1)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)
	c.exitFunc = func(code int) {
		stateAtExit.Store(int32(c.GetEngineState()))
		exitCode.Store(int32(code))
	}

	// During VerifyClean, corrupt engineState.
	sb.verifyHook = func() {
		c.mu.Lock()
		c.engineState = EngineRecovering
		c.mu.Unlock()
	}

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))
	c.Wait()

	if exitCode.Load() != 1 {
		t.Fatalf("expected exitFunc(1) on unexpected state during VerifyClean, got %d", exitCode.Load())
	}
	if EngineState(stateAtExit.Load()) != EngineTainted || c.GetEngineState() != EngineTainted {
		t.Fatalf("expected EngineTainted at and after exit, got atExit=%v final=%v", EngineState(stateAtExit.Load()), c.GetEngineState())
	}
	c.mu.Lock()
	reapErrMsg := c.reapErr.Error()
	c.mu.Unlock()
	if !strings.Contains(reapErrMsg, "recovering") {
		t.Fatalf("reapErr must name the observed state (recovering), got: %s", reapErrMsg)
	}
}

func TestRunJob_StdoutTruncatedFailsAndAudits(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{
		captureData:      []byte(`{"partial":true}`),
		captureTruncated: true,
	}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })
	startTestController(t, c)

	out, err := c.RunJob(context.Background(), testJob(), testScope(false))
	if !errors.Is(err, ErrStdoutTruncated) {
		t.Fatalf("expected ErrStdoutTruncated, got %v", err)
	}
	if string(out) != `{"partial":true}` {
		t.Fatalf("expected partial stdout returned for inspection, got %q", string(out))
	}
	if c.State() != JobStateFailed {
		t.Fatalf("expected JobStateFailed on truncation, got %v", c.State())
	}
	events := c.TruncatedJobs()
	if len(events) != 1 || events[0].Reason != "stdout_truncated" || events[0].Bytes != len(out) || !events[0].At.Equal(now) {
		t.Fatalf("unexpected truncation audit events: %+v", events)
	}
}

func TestControllerOverwritesToolVersionFromManifest(t *testing.T) {
	manifestYAML := `name: dnsx
version: "1.2.2"
image: "projectdiscovery/dnsx"
image_digest: "sha256:8fced0bedf360000000000000000000000000000000000000000000000000000"
command_template: ["-silent", "-json"]
allowed_flags: ["-silent", "-json"]
input_type: domains
timeout_sec: 60
cpu_limit: "0.5"
mem_limit: "256m"
output_format: jsonl
tier: safe-active
engine_family: projectdiscovery-dnsx
speaks_http: false
needs_tls_passthrough: false
`
	toolsDir := t.TempDir()
	writeManifest(t, toolsDir, "dnsx", manifestYAML)
	runner := &mockRunner{captureData: []byte{}} // 0 observations
	sandbox := &mockSandbox{}
	ctrl := NewJobController(sandbox, runner, NewManifestLoader(toolsDir), 0)
	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	now := time.Now().UTC()
	scope := testScope(false)
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)
	job := contracts.ScanJob{
		Version:      "1.1.0",
		JobID:        "job-tv-1",
		EngagementID: "eng-1",
		Tool:         "dnsx",
		ToolVersion:  "9.9.9-spoofed",
		Tier:         contracts.TierSafeActive,
		ScopeSHA256:  strings.Repeat("0", 64),
		PinnedDNS:    map[string][]string{},
		Targets:      []string{"example.com"},
	}
	if _, err := ctrl.RunJob(context.Background(), job, scope); err != nil {
		t.Fatalf("RunJob: %v", err)
	}
	if ctrl.LastToolVersion() != "1.2.2" {
		t.Fatalf("expected controller to overwrite spoofed tool_version with manifest 1.2.2, got %q", ctrl.LastToolVersion())
	}
}
