package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

// ErrEngineRecovering is returned by RunJob while ReapWithRetry is retrying.
var ErrEngineRecovering = errors.New("engine recovering: reap in progress")

// ErrEngineNotStarted is returned by RunJob before Start() succeeds.
var ErrEngineNotStarted = errors.New("engine not started")

// ErrStdoutTruncated is returned when a tool's captured stdout exceeded the cap.
var ErrStdoutTruncated = errors.New("tool stdout truncated")

// ErrProxyRouteViolation is returned when Nuclei attempts CONNECT or the proxy
// selects TLS passthrough instead of per-request interception.
var ErrProxyRouteViolation = errors.New("nuclei proxy route violation")

// StdoutTruncationEvent records an audit entry when tool stdout is capped.
type StdoutTruncationEvent struct {
	JobID  string
	Tool   string
	Reason string
	Bytes  int
	Limit  int64
	At     time.Time
}

// EngineState tracks whether the engine can accept new jobs.
type EngineState int

const (
	EngineUnstarted  EngineState = iota // initial; Start() not yet called
	EngineReady                         // Start() succeeded; jobs accepted
	EngineRecovering                    // ReapWithRetry or recoverLoop in progress
	EngineTainted                       // exitFunc called or imminent
)

func (s EngineState) String() string {
	switch s {
	case EngineUnstarted:
		return "unstarted"
	case EngineReady:
		return "ready"
	case EngineRecovering:
		return "recovering"
	case EngineTainted:
		return "tainted"
	default:
		return fmt.Sprintf("unknown(%d)", int(s))
	}
}

var validJobID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

const defaultGracePeriod = 30 * time.Second

// VerifyCleanFailure records what leaked so the caller can decide what to do.
type VerifyCleanFailure struct {
	JobID    string
	LeakedAt time.Time
	Detail   string
}

func (f VerifyCleanFailure) Error() string {
	return fmt.Sprintf("leaked resources for job %s: %s", f.JobID, f.Detail)
}

// JobController orchestrates the lifecycle of a single scan job.
// It rejects concurrent jobs: only one job runs at a time.
type JobController struct {
	sandbox   Sandbox
	runner    ContainerRunner
	loader    *ManifestLoader
	nowFn     func() time.Time
	proxyPort int

	proxyTrafficMonitor ProxyTrafficMonitor
	jobProxyTraffic     map[string]contracts.ProxyTrafficStats
	proxyCACertPEM      []byte
	evidenceStore       *EvidenceStore
	screenshotCfg       ScreenshotConfig

	gracePeriod time.Duration
	timerFn     func(d time.Duration, f func()) *time.Timer

	inspectImageID func(ctx context.Context, ref string) (string, error)
	exitFunc       func(int)

	mu          sync.Mutex
	state       JobState
	engineState EngineState
	activeID    string
	abortFn     context.CancelFunc
	aborted     *sync.Once
	reapErr     error
	reapMu      sync.Mutex

	// leakedJobs tracks jobs where VerifyClean failed. Audit record.
	leakedJobs []VerifyCleanFailure

	// truncatedJobs tracks jobs where tool stdout exceeded the capture cap. Audit record.
	truncatedJobs []StdoutTruncationEvent

	// wg tracks background recovery goroutines for clean shutdown and testing.
	wg sync.WaitGroup
}

func NewJobController(sandbox Sandbox, runner ContainerRunner, loader *ManifestLoader, proxyPort int) *JobController {
	return &JobController{
		sandbox:         sandbox,
		runner:          runner,
		loader:          loader,
		nowFn:           func() time.Time { return time.Now().UTC() },
		proxyPort:       proxyPort,
		jobProxyTraffic: make(map[string]contracts.ProxyTrafficStats),
		gracePeriod:     defaultGracePeriod,
		timerFn:         time.AfterFunc,
		state:           JobStateDone,
		engineState:     EngineUnstarted,
		exitFunc:        os.Exit,
	}
}

// SetProxyTrafficMonitor connects the controller to the per-job proxy.
// Call it before RunJob; route telemetry is mandatory for Nuclei jobs.
func (c *JobController) SetProxyTrafficMonitor(monitor ProxyTrafficMonitor) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeID != "" {
		return errors.New("cannot change proxy traffic monitor while a job is active")
	}
	c.proxyTrafficMonitor = monitor
	return nil
}

// SetProxyCACertPEM supplies the public CA certificate used by the transparent
// proxy. It is mounted read-only into HTTP-intercepting tools.
func (c *JobController) SetProxyCACertPEM(certPEM []byte) error {
	if err := validateProxyCACertPEM(certPEM); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeID != "" {
		return errors.New("cannot change proxy CA while a job is active")
	}
	c.proxyCACertPEM = append([]byte(nil), certPEM...)
	return nil
}

// ClearProxy removes the per-job proxy traffic monitor, CA certificate, and port between jobs.
func (c *JobController) ClearProxy() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeID != "" {
		return errors.New("cannot clear proxy while a job is active")
	}
	c.proxyTrafficMonitor = nil
	c.proxyCACertPEM = nil
	c.proxyPort = 0
	return nil
}

// SetProxyPort updates the proxy listener port before RunJob when no job is active.
func (c *JobController) SetProxyPort(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("invalid proxy port %d", port)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeID != "" {
		return errors.New("cannot change proxy port while a job is active")
	}
	c.proxyPort = port
	return nil
}

// SetEvidenceStore attaches an EvidenceStore whose expired artifacts are purged at Start.
func (c *JobController) SetEvidenceStore(store *EvidenceStore) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evidenceStore = store
}

// SetScreenshotConfig configures raw/timeout/byte options forwarded to the screenshot container.
func (c *JobController) SetScreenshotConfig(cfg ScreenshotConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.screenshotCfg = cfg
}

// ProxyTrafficForJob returns the route counters captured for a job.
func (c *JobController) ProxyTrafficForJob(jobID string) (contracts.ProxyTrafficStats, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	stats, ok := c.jobProxyTraffic[jobID]
	return stats, ok
}

// reapOnce runs a single Reap attempt via the sandbox.
func (c *JobController) reapOnce(ctx context.Context) ([]string, error) {
	return c.sandbox.Reap(ctx, false)
}

// ReapDryRun returns what Reap would clean without acting.
func (c *JobController) ReapDryRun(ctx context.Context) ([]string, error) {
	return c.sandbox.Reap(ctx, true)
}

// ReapWithRetry attempts Reap up to 3 times with backoff (1s, 5s between attempts).
// Each attempt has a 15s deadline. During retries, RunJob returns ErrEngineRecovering.
// If all attempts fail, calls exitFunc(1) so systemd can restart the process.
// Worst case wall time: ~51s (3×15s attempts + 1s + 5s sleeps).
//
// Callers arriving while another goroutine holds reapMu (e.g. during taint recovery)
// block for up to ~51s, then see Ready and return nil. This is correct: the caller
// waited for recovery to finish. If that is too slow, check GetEngineState() first.
func (c *JobController) ReapWithRetry(ctx context.Context) ([]string, error) {
	c.reapMu.Lock()
	defer c.reapMu.Unlock()

	c.mu.Lock()
	switch c.engineState {
	case EngineReady:
		c.mu.Unlock()
		return nil, nil
	case EngineRecovering:
		c.mu.Unlock()
		return nil, ErrEngineRecovering
	}
	prev := c.engineState
	c.engineState = EngineRecovering
	c.mu.Unlock()

	return c.recoverLoop(ctx, prev)
}

// recoverLoop runs up to 3 Reap attempts with backoff. Called by ReapWithRetry
// (which holds reapMu and sets Recovering) and directly by taint/VerifyClean
// goroutines (which also hold reapMu and have set Recovering).
func (c *JobController) recoverLoop(ctx context.Context, prev EngineState) ([]string, error) {
	delays := []time.Duration{1 * time.Second, 5 * time.Second}
	var lastErr error
	succeeded := false

	defer func() {
		c.mu.Lock()
		if succeeded {
			for _, lj := range c.leakedJobs {
				log.Printf("clearing leaked job: %s at %s: %s", lj.JobID, lj.LeakedAt, lj.Detail)
			}
			c.engineState = EngineReady
			c.reapErr = nil
			c.leakedJobs = nil
		} else if ctx.Err() != nil {
			c.engineState = prev
		} else {
			c.engineState = EngineTainted
			c.reapErr = lastErr
		}
		c.mu.Unlock()

		if !succeeded && ctx.Err() == nil {
			c.exitFunc(1)
		}
	}()

	for attempt := 0; attempt < 3; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		swept, err := c.reapOnce(attemptCtx)
		cancel()
		if err == nil {
			succeeded = true
			return swept, nil
		}
		lastErr = err

		if attempt < 2 {
			timer := time.NewTimer(delays[attempt])
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}

	return nil, fmt.Errorf("reap failed after 3 attempts, exiting: %w", lastErr)
}

// Start runs ReapWithRetry to clean up stale resources and transition to Ready.
// Idempotent: returns nil if already Ready. Failure reverts to Unstarted.
func (c *JobController) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.engineState == EngineReady {
		c.mu.Unlock()
		return nil
	}
	if c.engineState != EngineUnstarted {
		c.mu.Unlock()
		return fmt.Errorf("cannot start from state %v", c.engineState)
	}
	c.mu.Unlock()

	swept, err := c.ReapWithRetry(ctx)
	if err == nil && len(swept) > 0 {
		log.Printf("startup reap cleaned %d orphan(s): %v", len(swept), swept)
	}
	if err == nil {
		c.mu.Lock()
		store := c.evidenceStore
		c.mu.Unlock()
		if store != nil {
			if _, perr := store.PurgeExpired(c.nowFn()); perr != nil {
				return fmt.Errorf("startup evidence purge: %w", perr)
			}
		}
	}
	return err
}

// Wait blocks until all background recovery goroutines complete.
func (c *JobController) Wait() {
	c.wg.Wait()
}

// GetEngineState returns the current engine state. For testing and monitoring.
func (c *JobController) GetEngineState() EngineState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.engineState
}

// RunJob executes a scan job end-to-end. Returns observations and final status.
// Only one job may run at a time; a concurrent call returns an error.
func (c *JobController) RunJob(ctx context.Context, job contracts.ScanJob, scope contracts.ScopeRecord) ([]byte, error) {
	if err := c.acquire(job.JobID); err != nil {
		return nil, err
	}
	defer c.release()

	if err := validateJobID(job.JobID); err != nil {
		c.setState(JobStateFailed)
		return nil, err
	}

	manifest, err := c.loader.Load(job.Tool)
	if err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("load manifest: %w", err)
	}
	isNuclei := strings.EqualFold(manifest.Name, "nuclei")
	isZAP := strings.EqualFold(manifest.Name, "zap")
	isScreenshot := strings.EqualFold(manifest.Name, "screenshot")
	c.mu.Lock()
	proxyMonitor := c.proxyTrafficMonitor
	proxyCACertPEM := append([]byte(nil), c.proxyCACertPEM...)
	c.mu.Unlock()
	if err := validateHTTPToolProxyRequirements(manifest, proxyMonitor != nil, len(proxyCACertPEM) > 0); err != nil {
		c.setState(JobStateFailed)
		return nil, err
	}
	if isZAP && len(job.Targets) != 1 {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("zap requires exactly 1 target, got %d", len(job.Targets))
	}
	var proxyStatsBefore contracts.ProxyTrafficStats
	if proxyMonitor != nil {
		proxyStatsBefore = proxyMonitor.TrafficStats()
	}

	if err := c.checkTierAllowed(manifest.Tier, scope.TiersAllowed); err != nil {
		c.setState(JobStateFailed)
		return nil, err
	}

	ports := make([]uint16, len(scope.InScope.Ports))
	for i, p := range scope.InScope.Ports {
		if p < 1 || p > 65535 {
			c.setState(JobStateFailed)
			return nil, fmt.Errorf("port %d out of range", p)
		}
		ports[i] = uint16(p)
	}

	rate := int(scope.Limits.MaxRPS)
	if rate < 1 {
		rate = 1
	}

	var (
		argv []string
	)
	normalizedTargets, err := NormalizeInputTargets(manifest.InputType, job.Targets)
	if err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("normalize targets: %w", err)
	}
	switch manifest.InputType {
	case "domains":
		argv, err = BuildDomainArgv(manifest, job.Targets, ports, rate)
	case "urls":
		argv, err = BuildURLArgv(manifest, job.Targets, ports, rate)
	default:
		targets, perr := ParseTargets(job.Targets)
		if perr != nil {
			c.setState(JobStateFailed)
			return nil, fmt.Errorf("parse targets: %w", perr)
		}
		argv, err = BuildArgv(manifest, targets, ports, rate)
	}
	if err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("build argv: %w", err)
	}
	if isNuclei {
		if err := validateNucleiArgv(argv); err != nil {
			c.setState(JobStateFailed)
			return nil, err
		}
	}

	verifiedImage, err := verifyManifestImage(ctx, manifest, c.imageIDInspector())
	if err != nil {
		c.setState(JobStateFailed)
		return nil, err
	}

	stdinPayload := ""
	if !hasTemplateTargetSlot(manifest.CommandTemplate) && len(normalizedTargets) > 0 {
		stdinPayload = strings.Join(normalizedTargets, "\n") + "\n"
		const maxStdinBytes = 10 << 20
		if len(stdinPayload) > maxStdinBytes {
			c.setState(JobStateFailed)
			return nil, fmt.Errorf("stdin payload %d bytes exceeds %d limit", len(stdinPayload), maxStdinBytes)
		}
	}

	windowEnd, err := time.Parse(time.RFC3339, scope.Limits.Window.End)
	if err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("parse window end: %w", err)
	}

	// hard_stop: schema requires it, but if someone sends a zero-value scope
	// (bool default = false), the controller treats missing/false as false.
	// Explicit true means immediate kill at window end.
	// False means drain with grace period, then kill.
	hardStop := scope.Limits.HardStop

	jobCtx, jobCancel := context.WithCancel(ctx)
	defer jobCancel()

	var routeViolationMu sync.Mutex
	routeViolationReason := ""
	enforcesProxyRoute := isNuclei || isZAP || isScreenshot
	if enforcesProxyRoute {
		proxyMonitor.SetRouteViolationHandler(func(reason string) {
			routeViolationMu.Lock()
			if routeViolationReason == "" {
				routeViolationReason = reason
			}
			routeViolationMu.Unlock()
			c.mu.Lock()
			jobAborted := c.aborted
			c.mu.Unlock()
			// Close the proxy's active sockets and stop any queued proxy work
			// before aborting the sandbox and cancelling the container.
			proxyMonitor.Abort()
			c.abortNow(context.Background(), job.JobID, jobCancel, jobAborted)
		})
	}
	if proxyMonitor != nil {
		defer func() {
			if enforcesProxyRoute {
				proxyMonitor.SetRouteViolationHandler(nil)
			}
			stats := proxyMonitor.TrafficStats().Difference(proxyStatsBefore)
			c.mu.Lock()
			c.jobProxyTraffic[job.JobID] = stats
			c.mu.Unlock()
		}()
	}
	routeViolation := func() error {
		if !enforcesProxyRoute {
			return nil
		}
		routeViolationMu.Lock()
		reason := routeViolationReason
		routeViolationMu.Unlock()
		return nucleiRouteViolation(proxyMonitor.TrafficStats().Difference(proxyStatsBefore), reason)
	}

	c.mu.Lock()
	c.abortFn = jobCancel
	c.mu.Unlock()

	c.setState(JobStateRunning)

	// Set up window timer
	remaining := time.Until(windowEnd)
	if c.nowFn != nil {
		remaining = windowEnd.Sub(c.nowFn())
	}
	if remaining <= 0 {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("window has already ended")
	}
	isPassthroughTLS := manifest.NeedsTLSPassthrough && !manifest.SpeaksHTTP
	jobTimeout := time.Duration(manifest.TimeoutSec) * time.Second
	if isPassthroughTLS {
		scaled, terr := scaledPassthroughTimeout(manifest, scope.Limits.MaxRPS)
		if terr != nil {
			c.setState(JobStateFailed)
			return nil, terr
		}
		jobTimeout = scaled
		if remaining < jobTimeout {
			c.setState(JobStateFailed)
			return nil, fmt.Errorf("scope window remaining (%v) is shorter than scaled passthrough timeout (%v) for %s", remaining.Round(time.Second), jobTimeout, manifest.Name)
		}
	}

	c.mu.Lock()
	jobAborted := c.aborted
	c.mu.Unlock()

	windowTimer := c.timerFn(remaining, func() {
		c.handleWindowEnd(jobCtx, job.JobID, hardStop, jobCancel, jobAborted)
	})
	defer windowTimer.Stop()

	// Step 1: Create netns
	pauseID, err := c.sandbox.CreateNetns(jobCtx, job.JobID)
	if err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("create netns: %w", err)
	}

	// Ensure teardown + verify on any exit after netns creation.
	// If container Remove failed: swap to drop-only abort ruleset (fail-closed),
	// release flock so Reap can acquire it, kick off recoverLoop, and exit
	// immediately if Abort itself fails.
	removeFailed := false
	defer func() {
		c.setState(JobStateTeardown)
		if removeFailed {
			abortCtx, abortCancel := context.WithTimeout(context.Background(), 15*time.Second)
			abortErr := c.sandbox.Abort(abortCtx, job.JobID)
			abortCancel()

			c.mu.Lock()
			c.leakedJobs = append(c.leakedJobs, VerifyCleanFailure{
				JobID:    job.JobID,
				LeakedAt: c.nowFn(),
				Detail:   "container remove failed; abort ruleset applied",
			})

			if abortErr != nil {
				c.engineState = EngineTainted
				c.reapErr = fmt.Errorf("abort failed: %w", abortErr)
				c.mu.Unlock()
				c.exitFunc(1)
				return
			}

			if c.engineState != EngineReady {
				observed := c.engineState
				c.engineState = EngineTainted
				c.reapErr = fmt.Errorf("unexpected engine state %v during taint recovery", observed)
				c.mu.Unlock()
				c.exitFunc(1)
				return
			}
			c.engineState = EngineRecovering
			c.mu.Unlock()

			_ = c.sandbox.ReleaseLock(job.JobID)

			c.wg.Add(1)
			go func() {
				defer c.wg.Done()
				c.reapMu.Lock()
				defer c.reapMu.Unlock()
				c.recoverLoop(context.Background(), EngineReady)
			}()
			return
		}
		_ = c.sandbox.Teardown(context.Background(), job.JobID)
		vErr := c.sandbox.VerifyClean(context.Background(), job.JobID)
		if vErr != nil {
			c.mu.Lock()
			c.leakedJobs = append(c.leakedJobs, VerifyCleanFailure{
				JobID:    job.JobID,
				LeakedAt: c.nowFn(),
				Detail:   vErr.Error(),
			})

			if c.engineState != EngineReady {
				observed := c.engineState
				c.engineState = EngineTainted
				c.reapErr = fmt.Errorf("unexpected engine state %v during VerifyClean failure", observed)
				c.mu.Unlock()
				c.exitFunc(1)
				return
			}
			c.engineState = EngineRecovering
			c.mu.Unlock()

			c.wg.Add(1)
			go func() {
				defer c.wg.Done()
				c.reapMu.Lock()
				defer c.reapMu.Unlock()
				c.recoverLoop(context.Background(), EngineReady)
			}()
		}
	}()

	// Step 2: Set up nftables
	if err := c.sandbox.SetupNftables(jobCtx, job.JobID, scope, job.PinnedDNS); err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("setup nftables: %w", err)
	}

	// Step 3: Add per-tool nft rules
	if err := c.sandbox.AddToolRules(jobCtx, job.JobID, manifest, c.proxyPort, rate); err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("add tool rules: %w", err)
	}

	// Step 4: Start tool container
	env := buildEnv(manifest)
	if isScreenshot {
		c.mu.Lock()
		ssCfg := c.screenshotCfg
		c.mu.Unlock()
		if ssCfg.CaptureRaw {
			env["ORIONWEAVE_CAPTURE_RAW"] = "1"
		}
		if ssCfg.TimeoutMS > 0 {
			env["ORIONWEAVE_CAPTURE_TIMEOUT_MS"] = fmt.Sprintf("%d", ssCfg.TimeoutMS)
		}
		if ssCfg.MaxBytes > 0 {
			env["ORIONWEAVE_CAPTURE_MAX_BYTES"] = fmt.Sprintf("%d", ssCfg.MaxBytes)
		}
	}
	toolUser := "10001:10001"
	var zapNonce string
	if isZAP {
		toolUser = "1000:1000"
		zapNonce, err = generateReportNonce()
		if err != nil {
			c.setState(JobStateFailed)
			return nil, fmt.Errorf("generate ZAP report nonce: %w", err)
		}
		env["ORIONWEAVE_REPORT_NONCE"] = zapNonce
	}
	tmpfsSize := "64m"
	if isZAP {
		tmpfsSize = "1024m"
	} else if manifest.Name == "screenshot" {
		tmpfsSize = "512m"
	}
	spec := ContainerSpec{
		Image:          verifiedImage,
		Command:        argv,
		Stdin:          stdinPayload,
		Env:            env,
		ProxyCACertPEM: proxyCACertPEM,
		NetworkMode:    fmt.Sprintf("container:%s", pauseID),
		Runtime:        "runsc",
		User:           toolUser,
		ReadOnly:       true,
		CapDrop:        []string{"ALL"},
		NoNewPrivs:     true,
		MemLimit:       parseMemLimit(manifest.MemLimit),
		CPULimit:       parseCPULimit(manifest.CPULimit),
		PidsLimit:      256,
		TmpfsSize:      tmpfsSize,
		TmpfsZapWrk:    isZAP,
		Timeout:        jobTimeout,
		Labels:         map[string]string{"orionweave.job": job.JobID, "orionweave.tool": manifest.Name},
	}

	runCtx := jobCtx
	if spec.Timeout > 0 {
		var runCancel context.CancelFunc
		runCtx, runCancel = context.WithTimeout(jobCtx, spec.Timeout)
		defer runCancel()
	}

	containerID, err := c.runner.Create(runCtx, spec)
	if err != nil {
		c.setState(JobStateFailed)
		if routeErr := routeViolation(); routeErr != nil {
			return nil, routeErr
		}
		return nil, fmt.Errorf("create container: %w", err)
	}

	removeContainer := func() error {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer rmCancel()
		return c.runner.Remove(rmCtx, containerID)
	}

	// Re-check remaining scope window just before starting container.
	remainingNow := time.Until(windowEnd)
	if c.nowFn != nil {
		remainingNow = windowEnd.Sub(c.nowFn())
	}
	if remainingNow <= 0 || (isPassthroughTLS && remainingNow < jobTimeout) {
		rmErr := removeContainer()
		if rmErr != nil {
			removeFailed = true
		}
		c.setState(JobStateFailed)
		winErr := fmt.Errorf("scope window remaining (%v) is shorter than scaled passthrough timeout (%v) for %s", remainingNow.Round(time.Second), jobTimeout, manifest.Name)
		if remainingNow <= 0 {
			winErr = fmt.Errorf("window ended before container start")
		}
		return nil, errors.Join(winErr, rmErr)
	}

	if err := c.runner.Start(runCtx, containerID); err != nil {
		if rmErr := removeContainer(); rmErr != nil {
			removeFailed = true
		}
		c.setState(JobStateFailed)
		if routeErr := routeViolation(); routeErr != nil {
			return nil, routeErr
		}
		return nil, fmt.Errorf("start container: %w", err)
	}

	result, err := c.runner.Wait(runCtx, containerID)
	if err != nil {
		if rmErr := removeContainer(); rmErr != nil {
			removeFailed = true
		}
		c.setState(JobStateFailed)
		if routeErr := routeViolation(); routeErr != nil {
			return nil, routeErr
		}
		return nil, fmt.Errorf("wait container: %w", err)
	}

	maxStdoutBytes := int64(50 * 1024 * 1024) // 50 MiB default cap
	if isZAP {
		maxStdoutBytes = 12 * 1024 * 1024 // 12 MiB cap for ZAP sentinel-wrapped JSON
	}
	stdout, truncated, err := c.runner.CaptureStdout(runCtx, containerID, maxStdoutBytes)
	if err != nil {
		if rmErr := removeContainer(); rmErr != nil {
			removeFailed = true
		}
		c.setState(JobStateFailed)
		if routeErr := routeViolation(); routeErr != nil {
			return nil, routeErr
		}
		return nil, fmt.Errorf("capture stdout: %w", err)
	}
	if truncated {
		c.mu.Lock()
		c.truncatedJobs = append(c.truncatedJobs, StdoutTruncationEvent{
			JobID:  job.JobID,
			Tool:   manifest.Name,
			Reason: "stdout_truncated",
			Bytes:  len(stdout),
			Limit:  maxStdoutBytes,
			At:     c.nowFn(),
		})
		c.mu.Unlock()
		log.Printf("job %s tool %s: stdout truncated at %d bytes (limit %d)", job.JobID, manifest.Name, len(stdout), maxStdoutBytes)
		if rmErr := removeContainer(); rmErr != nil {
			removeFailed = true
		}
		if routeErr := routeViolation(); routeErr != nil {
			c.setState(JobStateFailed)
			return stdout, routeErr
		}
		// Defense-in-depth alongside defer c.release(), which also forces non-Done states to Failed.
		c.setState(JobStateFailed)
		// Return partial stdout alongside ErrStdoutTruncated so callers can inspect if needed.
		// ReconStepRunner.RunStep discards partial stdout on any non-nil error (fail closed).
		return stdout, fmt.Errorf("%w: tool %s output capped at %d bytes (limit %d)", ErrStdoutTruncated, manifest.Name, len(stdout), maxStdoutBytes)
	}

	if rmErr := removeContainer(); rmErr != nil {
		removeFailed = true
	}

	if routeErr := routeViolation(); routeErr != nil {
		c.setState(JobStateFailed)
		return nil, routeErr
	}

	if err := c.sandbox.RemoveToolRules(jobCtx, job.JobID, manifest.Name); err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("remove tool rules: %w", err)
	}

	if isZAP {
		if result.ExitCode != 0 && result.ExitCode != 1 {
			c.setState(JobStateFailed)
			return nil, fmt.Errorf("tool %s exited with code %d", manifest.Name, result.ExitCode)
		}
		reportBytes, extractErr := extractSentinelReport(stdout, zapNonce)
		if extractErr != nil {
			c.setState(JobStateFailed)
			return nil, fmt.Errorf("extract ZAP sentinel report: %w", extractErr)
		}
		// Write raw report 0600 and guarantee cleanup on every exit path.
		reportPath, writeErr := writeZAPTempReport(reportBytes)
		if writeErr != nil {
			c.setState(JobStateFailed)
			return nil, writeErr
		}
		defer os.Remove(reportPath)
		c.setState(JobStateDone)
		return reportBytes, nil
	}

	if result.ExitCode != 0 {
		c.setState(JobStateFailed)
		return stdout, fmt.Errorf("tool %s exited with code %d", manifest.Name, result.ExitCode)
	}
	if manifest.NeedsTLSPassthrough && proxyMonitor != nil {
		delta := proxyMonitor.TrafficStats().Difference(proxyStatsBefore)
		if delta.PassthroughRejections > 0 {
			c.setState(JobStateFailed)
			return stdout, fmt.Errorf("passthrough proxy rejected %d connections (queue/rate/scope/timeout)", delta.PassthroughRejections)
		}
	}

	c.setState(JobStateDone)
	return stdout, nil
}

func scaledPassthroughTimeout(manifest contracts.ToolManifest, maxRPS float64) (time.Duration, error) {
	if maxRPS <= 0 {
		return 0, fmt.Errorf("passthrough TLS tool %s requires MaxRPS > 0, got %v", manifest.Name, maxRPS)
	}
	estConns := 250.0
	if strings.EqualFold(manifest.Name, "sslyze") {
		estConns = 650.0
	}
	const maxAllowed = 15 * time.Minute
	needed := time.Duration(estConns/maxRPS)*time.Second + 180*time.Second
	if needed > maxAllowed {
		return 0, fmt.Errorf("MaxRPS=%v too low for %s (%.0f est connections exceeds %v budget)", maxRPS, manifest.Name, estConns, maxAllowed)
	}
	base := time.Duration(manifest.TimeoutSec) * time.Second
	if needed > base {
		return needed, nil
	}
	return base, nil
}

func (c *JobController) handleWindowEnd(ctx context.Context, jobID string, hardStop bool, cancel context.CancelFunc, jobAborted *sync.Once) {
	if hardStop {
		c.abortNow(ctx, jobID, cancel, jobAborted)
		return
	}

	c.mu.Lock()
	if c.activeID != jobID {
		c.mu.Unlock()
		return
	}
	c.state = JobStateDraining
	c.mu.Unlock()

	graceTimer := time.NewTimer(c.gracePeriod)
	defer graceTimer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-graceTimer.C:
		c.abortNow(ctx, jobID, cancel, jobAborted)
	}
}

func (c *JobController) abortNow(_ context.Context, jobID string, cancel context.CancelFunc, jobAborted *sync.Once) {
	if jobAborted == nil {
		return
	}
	jobAborted.Do(func() {
		c.mu.Lock()
		if c.activeID != jobID {
			c.mu.Unlock()
			return
		}
		c.state = JobStateAborting
		c.mu.Unlock()
		_ = c.sandbox.Abort(context.Background(), jobID)
		cancel()
	})
}

func (c *JobController) acquire(jobID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	switch c.engineState {
	case EngineUnstarted:
		return ErrEngineNotStarted
	case EngineRecovering:
		return ErrEngineRecovering
	case EngineTainted:
		return fmt.Errorf("engine tainted: %w", c.reapErr)
	}
	// EngineReady: check job slot
	if c.state != JobStateDone && c.state != JobStateFailed {
		return fmt.Errorf("concurrent job rejected: %s in %s", c.activeID, c.state)
	}
	c.activeID = jobID
	c.state = JobStateCreated
	c.aborted = &sync.Once{}
	return nil
}

func (c *JobController) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != JobStateDone && c.state != JobStateFailed {
		c.state = JobStateFailed
	}
	c.activeID = ""
	c.abortFn = nil
}

func (c *JobController) setState(s JobState) {
	c.mu.Lock()
	c.state = s
	c.mu.Unlock()
}

// State returns the current job state. For testing and monitoring.
func (c *JobController) State() JobState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

func (c *JobController) checkTierAllowed(toolTier contracts.Tier, allowed []contracts.Tier) error {
	for _, t := range allowed {
		if t == toolTier {
			return nil
		}
	}
	return fmt.Errorf("tool tier %q not in allowed tiers %v", toolTier, allowed)
}

var validReportNonceRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

func generateReportNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func validateZAPCommandTemplate(template []string) error {
	for _, tok := range template {
		trimmed := strings.TrimSpace(tok)
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "zap-full-scan.py") || strings.Contains(lower, "zap-api-scan.py") {
			return fmt.Errorf("ZAP manifest may not invoke active scan script %q", tok)
		}
		// -j (lowercase) enables modern/ajax spider in zap-baseline.py; -J (uppercase) is JSON report output.
		if trimmed == "-j" || lower == "-a" || lower == "--ajax" || lower == "--ajax-spider" {
			return fmt.Errorf("ZAP manifest may not include forbidden flag %q", tok)
		}
		for _, sub := range strings.Fields(trimmed) {
			subLower := strings.ToLower(sub)
			if sub == "-j" || subLower == "-a" || subLower == "--ajax" || subLower == "--ajax-spider" ||
				subLower == "-addoninstall" || subLower == "-addonupdate" || subLower == "-cmd" ||
				strings.Contains(subLower, "ajaxspider.enabled=true") {
				return fmt.Errorf("ZAP manifest -z option contains forbidden token %q", sub)
			}
		}
	}
	return nil
}

func extractSentinelReport(stdout []byte, nonce string) ([]byte, error) {
	if !validReportNonceRe.MatchString(nonce) {
		return nil, fmt.Errorf("invalid report nonce %q", nonce)
	}
	beginMarker := "@@ORIONWEAVE_REPORT_" + nonce + "_BEGIN@@"
	endMarker := "@@ORIONWEAVE_REPORT_" + nonce + "_END@@"
	text := strings.ReplaceAll(string(stdout), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	beginIdx := -1
	endIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == beginMarker {
			if beginIdx != -1 {
				return nil, errors.New("duplicate sentinel begin marker")
			}
			beginIdx = i
			continue
		}
		if trimmed == endMarker {
			if endIdx != -1 {
				return nil, errors.New("duplicate sentinel end marker")
			}
			endIdx = i
			continue
		}
		if beginIdx != -1 && endIdx == -1 {
			if strings.Contains(trimmed, "@@ORIONWEAVE_REPORT_") {
				return nil, fmt.Errorf("unexpected inner sentinel marker %q", trimmed)
			}
		}
	}
	if beginIdx == -1 || endIdx == -1 || endIdx <= beginIdx {
		return nil, errors.New("missing or out-of-order sentinel markers")
	}
	body := strings.TrimSpace(strings.Join(lines[beginIdx+1:endIdx], "\n"))
	if body == "" {
		return nil, errors.New("empty report between sentinel markers")
	}
	return []byte(body), nil
}

func writeZAPTempReport(data []byte) (string, error) {
	f, err := os.CreateTemp("", "orionweave-zap-report-*.json")
	if err != nil {
		return "", fmt.Errorf("create ZAP temp report: %w", err)
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("chmod ZAP temp report: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write ZAP temp report: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close ZAP temp report: %w", err)
	}
	return path, nil
}

func validateHTTPToolProxyRequirements(manifest contracts.ToolManifest, hasMonitor, hasCACert bool) error {
	isNuclei := strings.EqualFold(manifest.Name, "nuclei")
	isZAP := strings.EqualFold(manifest.Name, "zap")
	isScreenshot := strings.EqualFold(manifest.Name, "screenshot")
	if !isNuclei && !isZAP && !isScreenshot {
		return nil
	}
	tool := manifest.Name
	if !manifest.SpeaksHTTP {
		return fmt.Errorf("%s manifest must set speaks_http=true", tool)
	}
	if manifest.NeedsTLSPassthrough {
		return fmt.Errorf("%s requires TLS interception; needs_tls_passthrough must be false", tool)
	}
	if manifest.RequiresHTTP2 {
		return fmt.Errorf("%s requires HTTP/1.1 interception; requires_http2 must be false", tool)
	}
	if !hasMonitor {
		return fmt.Errorf("%s requires proxy route telemetry; refusing to start without a traffic monitor", tool)
	}
	if !hasCACert {
		return fmt.Errorf("%s requires the proxy CA certificate mounted read-only; refusing to start without CA trust", tool)
	}
	for _, allowed := range manifest.AllowedFlags {
		name := strings.SplitN(allowed, "=", 2)[0]
		if strings.EqualFold(name, "-insecure") || strings.EqualFold(name, "-no-verify") {
			return fmt.Errorf("%s manifest may not allow TLS verification bypass flag %q", tool, name)
		}
	}
	if isNuclei {
		hasZeroRetries := false
		for _, allowed := range manifest.AllowedFlags {
			if allowed == "-retries=0" {
				hasZeroRetries = true
				break
			}
		}
		if !hasZeroRetries {
			return errors.New("Nuclei manifest must pin -retries=0 so TLS trust failures cannot retry against the target")
		}
	}
	if isZAP {
		if err := validateZAPCommandTemplate(manifest.CommandTemplate); err != nil {
			return err
		}
	}
	return nil
}

func validateNucleiArgv(argv []string) error {
	retries := 0
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		trimmed := strings.TrimSpace(arg)
		if strings.HasPrefix(trimmed, "-") {
			if trimmed != arg && strings.Contains(strings.ToLower(trimmed), "retr") {
				return fmt.Errorf("Nuclei retry flag has surrounding whitespace: %q", arg)
			}
			optionName := strings.SplitN(trimmed, "=", 2)[0]
			optionName = strings.TrimLeft(optionName, "-")
			if strings.HasPrefix(strings.ToLower(optionName), "retr") && arg != "-retries=0" {
				return fmt.Errorf("Nuclei retry option must be pinned exactly as -retries=0, got %q", arg)
			}
		}
		if arg == "-insecure" || arg == "-no-verify" {
			return fmt.Errorf("Nuclei argv contains TLS verification bypass flag %q", arg)
		}
		var value string
		switch {
		case strings.HasPrefix(arg, "-retries="):
			value = strings.TrimPrefix(arg, "-retries=")
		case arg == "-retries":
			return errors.New("Nuclei retries must be pinned as the single argv token -retries=0")
		default:
			continue
		}
		retries++
		if value != "0" {
			return fmt.Errorf("Nuclei argv must set -retries=0, got %q", value)
		}
	}
	if retries != 1 {
		return fmt.Errorf("Nuclei argv must contain exactly one -retries=0, got %d retry flags", retries)
	}
	return nil
}

func nucleiRouteViolation(stats contracts.ProxyTrafficStats, callbackReason string) error {
	if callbackReason != "" {
		return fmt.Errorf("%w: %s", ErrProxyRouteViolation, callbackReason)
	}
	switch {
	case stats.ConnectAttempts > 0:
		return fmt.Errorf("%w: CONNECT attempts=%d", ErrProxyRouteViolation, stats.ConnectAttempts)
	case stats.PassthroughConnections > 0:
		return fmt.Errorf("%w: passthrough connections=%d", ErrProxyRouteViolation, stats.PassthroughConnections)
	case stats.TLSHandshakeFailures > 0:
		return fmt.Errorf("%w: TLS interception handshakes failed=%d; verify the proxy CA trust mount", ErrProxyRouteViolation, stats.TLSHandshakeFailures)
	}
	return nil
}

func validateJobID(id string) error {
	if !validJobID.MatchString(id) {
		return fmt.Errorf("invalid job_id %q: must match %s", id, validJobID.String())
	}
	return nil
}

func buildEnv(m contracts.ToolManifest) map[string]string {
	env := make(map[string]string)
	if m.SpeaksHTTP && !m.NeedsTLSPassthrough {
		env["SSL_CERT_FILE"] = "/etc/orionweave/ca.pem"
		env["REQUESTS_CA_BUNDLE"] = "/etc/orionweave/ca.pem"
		env["NODE_EXTRA_CA_CERTS"] = "/etc/orionweave/ca.pem"
	}
	return env
}

func parseMemLimit(s string) int64 {
	// Simple parser: 512m, 1g, etc.
	if len(s) < 2 {
		return 512 * 1024 * 1024
	}
	unit := s[len(s)-1]
	val := 0
	for _, c := range s[:len(s)-1] {
		if c >= '0' && c <= '9' {
			val = val*10 + int(c-'0')
		}
	}
	switch unit {
	case 'g', 'G':
		return int64(val) * 1024 * 1024 * 1024
	case 'm', 'M':
		return int64(val) * 1024 * 1024
	case 'k', 'K':
		return int64(val) * 1024
	default:
		return 512 * 1024 * 1024
	}
}

// TruncatedJobs returns a snapshot of jobs that failed due to stdout truncation.
func (c *JobController) TruncatedJobs() []StdoutTruncationEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]StdoutTruncationEvent, len(c.truncatedJobs))
	copy(out, c.truncatedJobs)
	return out
}

func parseCPULimit(s string) float64 {
	val := 0.0
	dot := false
	frac := 1.0
	for _, c := range s {
		if c == '.' {
			dot = true
			continue
		}
		if c >= '0' && c <= '9' {
			if dot {
				frac *= 10
				val += float64(c-'0') / frac
			} else {
				val = val*10 + float64(c-'0')
			}
		}
	}
	if val <= 0 {
		return 1.0
	}
	return val
}

var validImageIDRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

const zeroImageDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

func (c *JobController) imageIDInspector() func(ctx context.Context, ref string) (string, error) {
	if c.inspectImageID != nil {
		return c.inspectImageID
	}
	return dockerImageID
}

func dockerImageID(ctx context.Context, ref string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref).Output()
	if err != nil {
		return "", fmt.Errorf("inspect image %q: %w", ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// verifyManifestImage enforces provisional local image_id verification when
// manifest.ImageID is set, and returns the verified sha256:... image ID so
// the container runner launches exactly what was verified (never a mutable tag).
func verifyManifestImage(ctx context.Context, manifest contracts.ToolManifest, inspect func(context.Context, string) (string, error)) (string, error) {
	if manifest.ImageID == "" {
		return ImageRef(manifest), nil
	}
	if !validImageIDRe.MatchString(manifest.ImageID) || manifest.ImageID == zeroImageDigest {
		return "", fmt.Errorf("tool %q has invalid manifest image_id %q", manifest.Name, manifest.ImageID)
	}
	if inspect == nil {
		return "", fmt.Errorf("tool %q requires image_id verification but no inspector is configured", manifest.Name)
	}
	ref := manifest.Image + ":" + manifest.Version
	actualID, err := inspect(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("verify image_id for %q: %w", ref, err)
	}
	actualID = strings.TrimSpace(actualID)
	if !validImageIDRe.MatchString(actualID) || actualID == zeroImageDigest {
		return "", fmt.Errorf("image %q returned invalid ID %q", ref, actualID)
	}
	if actualID != manifest.ImageID {
		return "", fmt.Errorf("image %q ID mismatch: got %s, manifest expects %s", ref, actualID, manifest.ImageID)
	}
	return actualID, nil
}
