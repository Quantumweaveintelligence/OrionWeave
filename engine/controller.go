package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

// ErrEngineRecovering is returned by RunJob while ReapWithRetry is retrying.
var ErrEngineRecovering = errors.New("engine recovering: reap in progress")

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

	gracePeriod time.Duration
	timerFn     func(d time.Duration, f func()) *time.Timer

	exitFunc func(int)

	mu           sync.Mutex
	state        JobState
	activeID     string
	abortFn      context.CancelFunc
	aborted      *sync.Once
	reapErr      error
	recovering      bool
	recoveryLaunched atomic.Bool
	reapMu          sync.Mutex

	// leakedJobs tracks jobs where VerifyClean failed.
	// Controller refuses new jobs until the reaper clears them.
	leakedJobs []VerifyCleanFailure
}

func NewJobController(sandbox Sandbox, runner ContainerRunner, loader *ManifestLoader, proxyPort int) *JobController {
	return &JobController{
		sandbox:     sandbox,
		runner:      runner,
		loader:      loader,
		nowFn:       func() time.Time { return time.Now().UTC() },
		proxyPort:   proxyPort,
		gracePeriod: defaultGracePeriod,
		timerFn:     time.AfterFunc,
		state:       JobStateDone,
		exitFunc:    os.Exit,
	}
}

// Reap sweeps orphaned resources from a previous crash (single attempt).
// Prefer ReapWithRetry for startup and recovery paths.
func (c *JobController) Reap(ctx context.Context) ([]string, error) {
	swept, err := c.sandbox.Reap(ctx, false)
	c.mu.Lock()
	c.reapErr = err
	if err == nil {
		c.leakedJobs = nil
	}
	c.mu.Unlock()
	return swept, err
}

// ReapDryRun returns what Reap would clean without acting.
func (c *JobController) ReapDryRun(ctx context.Context) ([]string, error) {
	return c.sandbox.Reap(ctx, true)
}

// ReapWithRetry attempts Reap up to 3 times with backoff (1s, 5s between attempts).
// Each attempt has a 15s deadline. During retries, RunJob returns ErrEngineRecovering.
// If all attempts fail, calls exitFunc(1) so systemd can restart the process.
// Worst case wall time: ~51s (3×15s attempts + 1s + 5s sleeps).
func (c *JobController) ReapWithRetry(ctx context.Context) ([]string, error) {
	c.reapMu.Lock()
	defer c.reapMu.Unlock()

	delays := []time.Duration{1 * time.Second, 5 * time.Second}
	var lastErr error

	for attempt := 0; attempt < 3; attempt++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		swept, err := c.Reap(attemptCtx)
		cancel()
		if err == nil {
			c.mu.Lock()
			c.recovering = false
			c.mu.Unlock()
			c.recoveryLaunched.Store(false)
			return swept, nil
		}
		lastErr = err

		if attempt < 2 {
			c.mu.Lock()
			c.recovering = true
			c.mu.Unlock()

			timer := time.NewTimer(delays[attempt])
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}

	c.mu.Lock()
	c.recovering = false
	c.mu.Unlock()

	c.exitFunc(1)
	return nil, fmt.Errorf("reap failed after 3 attempts, exiting: %w", lastErr)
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

	if err := c.checkTierAllowed(manifest.Tier, scope.TiersAllowed); err != nil {
		c.setState(JobStateFailed)
		return nil, err
	}

	targets, err := ParseTargets(job.Targets)
	if err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("parse targets: %w", err)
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

	argv, err := BuildArgv(manifest, targets, ports, rate)
	if err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("build argv: %w", err)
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
	// release flock so Reap can acquire it, kick off ReapWithRetry, and exit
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
			c.mu.Unlock()

			if abortErr != nil {
				c.exitFunc(1)
				return
			}

			_ = c.sandbox.ReleaseLock(job.JobID)

			if c.recoveryLaunched.CompareAndSwap(false, true) {
				go c.ReapWithRetry(context.Background())
			}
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
			c.mu.Unlock()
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
	spec := ContainerSpec{
		Image:      ImageRef(manifest),
		Command:    argv,
		Env:        buildEnv(manifest),
		NetworkMode: fmt.Sprintf("container:%s", pauseID),
		Runtime:    "runsc",
		User:       "10001:10001",
		ReadOnly:   true,
		CapDrop:    []string{"ALL"},
		NoNewPrivs: true,
		MemLimit:   parseMemLimit(manifest.MemLimit),
		CPULimit:   parseCPULimit(manifest.CPULimit),
		PidsLimit:  256,
		TmpfsSize:  "64m",
		Timeout:    time.Duration(manifest.TimeoutSec) * time.Second,
		Labels:     map[string]string{"orionweave.job": job.JobID, "orionweave.tool": manifest.Name},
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
		return nil, fmt.Errorf("create container: %w", err)
	}

	removeContainer := func() error {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer rmCancel()
		return c.runner.Remove(rmCtx, containerID)
	}

	if err := c.runner.Start(runCtx, containerID); err != nil {
		if rmErr := removeContainer(); rmErr != nil {
			removeFailed = true
		}
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("start container: %w", err)
	}

	result, err := c.runner.Wait(runCtx, containerID)
	if err != nil {
		if rmErr := removeContainer(); rmErr != nil {
			removeFailed = true
		}
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("wait container: %w", err)
	}

	const maxStdoutBytes = 50 * 1024 * 1024 // 50 MiB cap
	stdout, err := c.runner.CaptureStdout(runCtx, containerID, maxStdoutBytes)
	if err != nil {
		if rmErr := removeContainer(); rmErr != nil {
			removeFailed = true
		}
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("capture stdout: %w", err)
	}

	if rmErr := removeContainer(); rmErr != nil {
		removeFailed = true
	}

	if err := c.sandbox.RemoveToolRules(jobCtx, job.JobID, manifest.Name); err != nil {
		c.setState(JobStateFailed)
		return nil, fmt.Errorf("remove tool rules: %w", err)
	}

	if result.ExitCode != 0 {
		c.setState(JobStateFailed)
		return stdout, fmt.Errorf("tool %s exited with code %d", manifest.Name, result.ExitCode)
	}

	c.setState(JobStateDone)
	return stdout, nil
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

	if c.recovering {
		return ErrEngineRecovering
	}
	if c.reapErr != nil {
		return fmt.Errorf("reap failed; refusing new job: %w", c.reapErr)
	}
	if len(c.leakedJobs) > 0 {
		return fmt.Errorf("controller has leaked resources from previous jobs; run Reap first: %v", c.leakedJobs)
	}

	if c.state != JobStateDone && c.state != JobStateFailed {
		return fmt.Errorf("concurrent job rejected: job %s is in state %s", c.activeID, c.state)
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
