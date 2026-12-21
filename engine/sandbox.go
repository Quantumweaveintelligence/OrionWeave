package engine

import (
	"context"
	"fmt"
	"io"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

// Sandbox manages network namespace and nftables lifecycle for a job.
// Linux implementation in sandbox_linux.go. Test stub in sandbox_stub_test.go.
type Sandbox interface {
	// CreateNetns creates a network namespace for the job and returns the
	// pause container ID that holds it. The nft table lives on the host-side
	// veth of this pause container. The proxy listens inside this netns.
	// Tool containers join via --network=container:<pauseID>.
	CreateNetns(ctx context.Context, jobID string) (pauseContainerID string, err error)

	// SetupNftables installs inet-family nft rules on the job's namespace:
	// default-drop for IPv4 and IPv6, DNS stub allowlist, rate limits.
	// When scope allows only IPv4, IPv6 is also disabled via sysctl.
	// Rules are applied atomically via nft -f - from typed values.
	SetupNftables(ctx context.Context, jobID string, scope contracts.ScopeRecord, pinnedIPs map[string][]string) error

	// AddToolRules adds per-tool nft rules.
	// speaks_http=true: redirect allowed TCP ports to proxyPort.
	// speaks_http=false: IP:port allowlist only, no redirect.
	// nft ct state new limit is set 10-20% above the given ratePerSec.
	AddToolRules(ctx context.Context, jobID string, manifest contracts.ToolManifest, proxyPort int, ratePerSec int) error

	// RemoveToolRules removes per-tool nft rules.
	RemoveToolRules(ctx context.Context, jobID string, toolName string) error

	// Abort runs step 1 of the abort sequence: swap to drop-all ruleset and flush conntrack.
	// After this call, no new or established connections can pass, including the proxy's.
	Abort(ctx context.Context, jobID string) error

	// Teardown runs steps 2-4: kill containers, stop proxy, delete netns and pause container.
	Teardown(ctx context.Context, jobID string) error

	// ReleaseLock releases the per-job flock without tearing down nft tables
	// or containers. Used by the taint path so Reap can acquire the lock.
	ReleaseLock(jobID string) error

	// VerifyClean checks for leaked netns, processes, mounts, containers.
	// Returns an error describing any leaked resources.
	VerifyClean(ctx context.Context, jobID string) error

	// Reap sweeps stale ow-* namespaces, nft tables, and orionweave.job=* containers
	// left by a previous crash. Matches on label + ow- prefix.
	// If dryRun is true, returns what would be cleaned without acting.
	Reap(ctx context.Context, dryRun bool) ([]string, error)
}

// ContainerRunner manages Docker container lifecycle.
type ContainerRunner interface {
	Create(ctx context.Context, spec ContainerSpec) (containerID string, err error)
	Start(ctx context.Context, containerID string) error
	Wait(ctx context.Context, containerID string) (ContainerResult, error)
	CaptureStdout(ctx context.Context, containerID string, maxBytes int64) (stdout []byte, truncated bool, err error)
	Remove(ctx context.Context, containerID string) error
}

// ContainerSpec defines a hardened container configuration.
type ContainerSpec struct {
	Image          string            // image@sha256:... (digest, not tag)
	Command        []string          // built by BuildArgv, never a shell
	Stdin          string            // optional stdin payload (e.g. hostnames for dnsx)
	Env            map[string]string // SSL_CERT_FILE, etc.
	ProxyCACertPEM []byte
	Mounts         []ContainerMount
	NetworkMode    string // container:<pause-container-id>
	Runtime        string // runsc
	User           string // 10001:10001
	ReadOnly       bool
	CapDrop        []string // ["ALL"]
	NoNewPrivs     bool
	MemLimit       int64
	CPULimit       float64
	PidsLimit      int64
	TmpfsSize      string // e.g. "64m"
	TmpfsZapWrk    bool   // mount /zap/wrk writable by uid 1000 (mode 0700, 20m)
	Timeout        time.Duration
	Labels         map[string]string // {"orionweave.job": jobID}
}

type ContainerMount struct {
	Source   string
	Target   string
	ReadOnly bool
}

// ContainerResult holds the exit status and any error from a container run.
type ContainerResult struct {
	ExitCode int
	Error    error
}

// ProxyProcess represents a running proxy process inside a job netns.
type ProxyProcess interface {
	// PID returns the OS process ID of the proxy.
	PID() int
	// Stop terminates the proxy process.
	Stop(ctx context.Context) error
	// Stdout returns a reader for the proxy's stdout/stderr.
	Stdout() io.Reader
}

// ProxyTrafficMonitor exposes per-job interception route counters and can
// abort a job immediately when a forbidden route is selected.
type ProxyTrafficMonitor interface {
	TrafficStats() contracts.ProxyTrafficStats
	SetRouteViolationHandler(func(string))
	Abort()
}

// JobState tracks the lifecycle state of a job within the controller.
type JobState int

const (
	JobStateCreated JobState = iota
	JobStateRunning
	JobStateDraining
	JobStateAborting
	JobStateTeardown
	JobStateDone
	JobStateFailed
)

func (s JobState) String() string {
	switch s {
	case JobStateCreated:
		return "created"
	case JobStateRunning:
		return "running"
	case JobStateDraining:
		return "draining"
	case JobStateAborting:
		return "aborting"
	case JobStateTeardown:
		return "teardown"
	case JobStateDone:
		return "done"
	case JobStateFailed:
		return "failed"
	default:
		return fmt.Sprintf("unknown(%d)", int(s))
	}
}
