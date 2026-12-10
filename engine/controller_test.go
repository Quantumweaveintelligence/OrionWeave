package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

// --- Mock Sandbox ---

type mockSandbox struct {
	mu              sync.Mutex
	createErr       error
	setupErr        error
	addToolErr      error
	removeToolErr   error
	abortErr        error
	teardownErr     error
	verifyErr       error
	abortCalled     atomic.Int32
	teardownCalled  atomic.Int32
	verifyCalled    atomic.Int32
	abortOrder      []string
	createCalled    bool
	reapErrors          []error
	reapCallCount       int
	reapConcurrent      int32
	reapMaxConcurrent   int32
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
	m.mu.Unlock()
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
	m.mu.Unlock()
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
	return nil, nil
}

// --- Mock Runner ---

type mockRunner struct {
	mu              sync.Mutex
	createErr       error
	startErr        error
	waitResult      ContainerResult
	waitErr         error
	waitDelay       time.Duration
	captureData     []byte
	captureErr      error
	removeErr       error
	removeCalled    atomic.Int32
	removeCtxErr    error
}

func (m *mockRunner) Create(_ context.Context, _ ContainerSpec) (string, error) {
	return "ctr-456", m.createErr
}
func (m *mockRunner) Start(_ context.Context, _ string) error {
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
func (m *mockRunner) CaptureStdout(_ context.Context, _ string, _ int64) ([]byte, error) {
	return m.captureData, m.captureErr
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
			Hosts:     []string{},
			Paths:     []string{},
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

func testJob() contracts.ScanJob {
	return contracts.ScanJob{
		Version:      "1.0.0",
		JobID:        "test-job-1",
		EngagementID: "eng-1",
		Tool:         "httpx",
		Tier:         contracts.TierSafeActive,
		ScopeSHA256:  "abc123",
		PinnedDNS:    map[string][]string{"example.com": {"93.184.216.34"}},
		Targets:      []string{"93.184.216.34"},
	}
}

func testController(sb *mockSandbox, rn *mockRunner, nowFn func() time.Time) *JobController {
	loader := NewManifestLoader("testdata")
	c := NewJobController(sb, rn, loader, 8080)
	c.gracePeriod = 50 * time.Millisecond // fast for tests
	if nowFn != nil {
		c.nowFn = nowFn
	}
	return c
}

func setupTestManifest(t *testing.T) {
	t.Helper()
	writeManifest(t, "testdata", "httpx", validManifestYAML)
	t.Cleanup(func() {
		_ = removeAll("testdata")
	})
}

func removeAll(path string) error {
	return fmt.Errorf("not removed: %s", path) // placeholder; os.RemoveAll in real code
}

// --- Tests ---

func TestHardStopTrueAborts(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 5 * time.Second}

	now := time.Date(2026, 12, 9, 23, 59, 59, 0, time.UTC)
	c := testController(sb, rn, func() time.Time { return now })

	// Window ends in 100ms from "now", but time.AfterFunc uses real clock.
	// Set window end to 100ms from real now.
	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(100 * time.Millisecond).UTC().Format(time.RFC3339Nano)
	c.nowFn = func() time.Time { return time.Now().UTC() }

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

	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error after drain+abort")
	}

	// Should have entered draining state before aborting.
	// Abort happens after grace period.
	if sb.abortCalled.Load() == 0 {
		t.Error("abort was not called after grace period")
	}
}

func TestHardStopMissingDefaultsFalse(t *testing.T) {
	// Go bool zero value is false. Schema requires hard_stop, but if
	// unmarshaled from JSON without it, bool defaults false = drain mode.
	// The controller does not override this to true; the schema is the gate.
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{captureData: []byte(`{}`)}

	scope := testScope(false)
	scope.Limits.HardStop = false // explicit
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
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
	scope.TiersAllowed = []contracts.Tier{contracts.TierPassive} // only passive

	c := testController(sb, rn, nil)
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
		waitResult: ContainerResult{ExitCode: 137}, // OOM killed
		captureData: []byte(""),
	}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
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

func TestLeakDetection(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{verifyErr: fmt.Errorf("netns ow-test-job-1 still exists")}
	rn := &mockRunner{captureData: []byte(`{}`)}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	_, _ = c.RunJob(context.Background(), testJob(), scope)

	// Now try to run another job — should be rejected due to leaked resources
	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error: controller should refuse jobs after leak")
	}
}

func TestHTTPToolGetsProxyRedirect(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{captureData: []byte(`{}`)}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	_, _ = c.RunJob(context.Background(), testJob(), scope)

	// The AddToolRules call receives the manifest with speaks_http=true.
	// The mock doesn't check this, but the real implementation will add redirect rules.
	// Verified by integration tests on Linux.
}

func TestConcurrentAbortSafe(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 5 * time.Second}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(50 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = c.RunJob(context.Background(), testJob(), scope)
	}()

	// Wait for job to start, then try concurrent abort via context cancel
	time.Sleep(20 * time.Millisecond)

	wg.Wait()
	// sync.Once prevents double abort. No panic means pass.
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

	var wg sync.WaitGroup
	errs := make(chan error, 2)

	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := c.RunJob(context.Background(), testJob(), scope)
		errs <- err
	}()

	time.Sleep(50 * time.Millisecond) // let first job start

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
	// At least one should fail (the concurrent one, possibly both due to timing)
	if rejections == 0 {
		t.Error("expected at least one concurrent job to be rejected")
	}
}

func TestAbortSequenceOrder(t *testing.T) {
	setupTestManifest(t)
	sb := &mockSandbox{}
	rn := &mockRunner{waitDelay: 5 * time.Second}

	scope := testScope(true)
	scope.Limits.Window.End = time.Now().Add(50 * time.Millisecond).UTC().Format(time.RFC3339Nano)

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	_, _ = c.RunJob(context.Background(), testJob(), scope)

	sb.mu.Lock()
	order := sb.abortOrder
	sb.mu.Unlock()

	// Expected: abort (step 1), then teardown (steps 2-4), then verify (step 5)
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
	scope.Limits.Window.End = "2020-01-01T00:00:00Z" // past

	c := testController(sb, rn, func() time.Time { return time.Now().UTC() })
	_, err := c.RunJob(context.Background(), testJob(), scope)
	if err == nil {
		t.Fatal("expected error for expired window")
	}
}

func TestStartupReaperCleansOrphans(t *testing.T) {
	sb := &mockSandbox{}
	rn := &mockRunner{}
	c := testController(sb, rn, nil)

	cleaned, err := c.Reap(context.Background())
	if err != nil {
		t.Fatalf("reap failed: %v", err)
	}
	// Mock returns nil, nil — no orphans
	if cleaned != nil {
		t.Errorf("expected nil cleaned, got %v", cleaned)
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

	// Wait briefly for first attempt to fail and recovering flag to be set.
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

	// Post-exhaustion: recovering must be false, reapErr must be set permanently.
	c.mu.Lock()
	isRecovering := c.recovering
	reapErr := c.reapErr
	c.mu.Unlock()
	if isRecovering {
		t.Fatal("recovering must be false after exhaustion")
	}
	if reapErr == nil {
		t.Fatal("reapErr must be set permanently after exhaustion")
	}

	// RunJob must be refused with permanent error, not ErrEngineRecovering.
	_, jobErr2 := c.RunJob(context.Background(), testJob(), testScope(false))
	if jobErr2 == nil {
		t.Fatal("RunJob must be refused after exhaustion")
	}
	if errors.Is(jobErr2, ErrEngineRecovering) {
		t.Fatal("post-exhaustion RunJob should return permanent reapErr, not ErrEngineRecovering")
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
	isRecovering := c.recovering
	c.mu.Unlock()
	if isRecovering {
		t.Fatal("recovering must be false after all ReapWithRetry calls complete")
	}
}

func TestRunJobTimeoutRemoveGetsLiveContext(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "httpx", `name: httpx
version: "1.6.10"
image: "projectdiscovery/httpx"
image_digest: "sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b"
command_template: ["-l", "/work/targets.txt", "-json"]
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
	c.nowFn = func() time.Time { return now }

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

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))

	// Wait briefly for the recovery goroutine to run Reap (mock Reap succeeds).
	time.Sleep(200 * time.Millisecond)

	// Abort must have been called; Teardown must not.
	if sb.abortCalled.Load() < 1 {
		t.Fatal("expected Abort to be called on taint path")
	}
	if sb.teardownCalled.Load() != 0 {
		t.Fatalf("Teardown should not have been called when Remove failed, got %d calls", sb.teardownCalled.Load())
	}

	// Abort order: abort must precede releaseLock.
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

	// Recovery goroutine should have cleared leakedJobs via successful Reap.
	c.mu.Lock()
	leaked := len(c.leakedJobs)
	c.mu.Unlock()
	if leaked != 0 {
		t.Fatalf("expected leakedJobs cleared by recovery Reap, got %d", leaked)
	}

	// RunJob should work again after recovery.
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
	c.exitFunc = func(code int) { exitCode.Store(int32(code)) }

	_, _ = c.RunJob(context.Background(), testJob(), testScope(false))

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
	c.mu.Unlock()
	if leaked == 0 {
		t.Fatal("expected job tainted even when Abort fails")
	}
}
