package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var rePinnedImageRef = regexp.MustCompile(`^.+@sha256:[a-f0-9]{64}$`)

type capturedOutput struct {
	data      []byte
	truncated bool
}

// DockerContainerRunner implements ContainerRunner using the Docker CLI.
// It enforces digest-pinned images, dropped capabilities, read-only rootfs,
// no-new-privileges, explicit memory/CPU/PID limits, and optional stdin piping.
type DockerContainerRunner struct {
	mu          sync.Mutex
	stdins      map[string]string
	runOutputs  map[string]capturedOutput
	stdoutLimit int64
}

func NewDockerContainerRunner() *DockerContainerRunner {
	return &DockerContainerRunner{
		stdins:      make(map[string]string),
		runOutputs:  make(map[string]capturedOutput),
		stdoutLimit: 4 * 1024 * 1024, // 4 MiB default cap
	}
}

func buildDockerCreateArgs(spec ContainerSpec) ([]string, error) {
	if !rePinnedImageRef.MatchString(spec.Image) {
		return nil, fmt.Errorf("refusing unpinned container image %q (must be image@sha256:<64 hex>)", spec.Image)
	}
	if spec.NetworkMode == "" {
		return nil, fmt.Errorf("NetworkMode is required (must be container:<pauseID> or none)")
	}
	if spec.NetworkMode != "none" && !strings.HasPrefix(spec.NetworkMode, "container:") {
		return nil, fmt.Errorf("disallowed NetworkMode %q (must be container:<pauseID> or none)", spec.NetworkMode)
	}
	if len(spec.Command) == 0 {
		return nil, fmt.Errorf("container Command is required")
	}

	args := []string{"create"}
	if spec.Stdin != "" {
		args = append(args, "-i")
	}
	args = append(args,
		"--network", spec.NetworkMode,
		"--security-opt", "no-new-privileges",
	)
	if spec.Runtime != "" {
		args = append(args, "--runtime", spec.Runtime)
	}
	if spec.User != "" {
		args = append(args, "--user", spec.User)
	}
	if spec.ReadOnly {
		args = append(args, "--read-only")
	}
	for _, capName := range spec.CapDrop {
		args = append(args, "--cap-drop", capName)
	}
	if spec.MemLimit > 0 {
		args = append(args, "--memory", strconv.FormatInt(spec.MemLimit, 10))
	}
	if spec.CPULimit > 0 {
		args = append(args, "--cpus", strconv.FormatFloat(spec.CPULimit, 'f', 2, 64))
	}
	if spec.PidsLimit > 0 {
		args = append(args, "--pids-limit", strconv.FormatInt(spec.PidsLimit, 10))
	}
	if spec.TmpfsSize != "" {
		args = append(args, "--tmpfs", "/tmp:size="+spec.TmpfsSize)
	}
	for k, v := range spec.Env {
		args = append(args, "-e", k+"="+v)
	}
	for k, v := range spec.Labels {
		args = append(args, "--label", k+"="+v)
	}
	args = append(args, spec.Image)
	args = append(args, spec.Command...)
	return args, nil
}

func (r *DockerContainerRunner) Create(ctx context.Context, spec ContainerSpec) (string, error) {
	args, err := buildDockerCreateArgs(spec)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker create failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	id := strings.TrimSpace(stdout.String())
	if id == "" {
		return "", fmt.Errorf("docker create returned empty container ID")
	}
	if spec.Stdin != "" {
		r.mu.Lock()
		r.stdins[id] = spec.Stdin
		r.mu.Unlock()
	}
	return id, nil
}

func (r *DockerContainerRunner) Start(ctx context.Context, containerID string) error {
	r.mu.Lock()
	stdin, hasStdin := r.stdins[containerID]
	delete(r.stdins, containerID)
	r.mu.Unlock()

	if !hasStdin {
		cmd := exec.CommandContext(ctx, "docker", "start", containerID)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("docker start %s failed: %w (%s)", containerID, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	// Attach stdin so tools like dnsx receive newline-delimited targets and close EOF.
	cmd := exec.CommandContext(ctx, "docker", "start", "-a", "-i", containerID)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	stdoutLW, err := newLimitedWriter(&stdout, r.stdoutLimit)
	if err != nil {
		return err
	}
	stderrLW, err := newLimitedWriter(&stderr, 64*1024)
	if err != nil {
		return err
	}
	cmd.Stdout = stdoutLW
	cmd.Stderr = stderrLW
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker start -a -i %s failed: %w (stderr: %s)", containerID, err, formatTruncatedStderr(stderr.String(), stderrLW.truncated))
	}
	// cmd.Run waits for stdout/stderr copy goroutines before returning, so reading
	// stdoutLW.truncated here is race-free.
	r.mu.Lock()
	r.runOutputs[containerID] = capturedOutput{
		data:      stdout.Bytes(),
		truncated: stdoutLW.truncated,
	}
	r.mu.Unlock()
	return nil
}

func (r *DockerContainerRunner) Wait(ctx context.Context, containerID string) (ContainerResult, error) {
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(waitCtx, "docker", "wait", containerID)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ContainerResult{ExitCode: -1, Error: ctxErr}, fmt.Errorf("docker wait %s: %w", containerID, ctxErr)
		}
		return ContainerResult{ExitCode: -1, Error: err}, fmt.Errorf("docker wait %s failed: %w (stderr: %s)", containerID, err, strings.TrimSpace(stderr.String()))
	}
	code, err := strconv.Atoi(strings.TrimSpace(stdout.String()))
	if err != nil {
		return ContainerResult{ExitCode: -1, Error: err}, fmt.Errorf("parse exit code for %s: %w", containerID, err)
	}
	return ContainerResult{ExitCode: code}, nil
}

func (r *DockerContainerRunner) CaptureStdout(ctx context.Context, containerID string, maxBytes int64) ([]byte, bool, error) {
	if maxBytes < 0 {
		return nil, false, fmt.Errorf("CaptureStdout maxBytes must be >= 0, got %d", maxBytes)
	}
	limit := maxBytes
	if limit == 0 {
		limit = r.stdoutLimit
	}

	r.mu.Lock()
	cached, ok := r.runOutputs[containerID]
	delete(r.runOutputs, containerID)
	r.mu.Unlock()
	if ok {
		out := cached.data
		trunc := cached.truncated
		if int64(len(out)) > limit {
			out = out[:limit]
			trunc = true
		}
		return out, trunc, nil
	}

	cmd := exec.CommandContext(ctx, "docker", "logs", containerID)
	var stdout bytes.Buffer
	stdoutLW, err := newLimitedWriter(&stdout, limit)
	if err != nil {
		return nil, false, err
	}
	stderrLW, err := newLimitedWriter(io.Discard, 64*1024)
	if err != nil {
		return nil, false, err
	}
	cmd.Stdout = stdoutLW
	cmd.Stderr = stderrLW
	if err := cmd.Run(); err != nil {
		return nil, false, fmt.Errorf("docker logs %s failed: %w", containerID, err)
	}
	// cmd.Run waits for stdout/stderr copy goroutines before returning, so reading
	// stdoutLW.truncated here is race-free.
	return stdout.Bytes(), stdoutLW.truncated, nil
}

func (r *DockerContainerRunner) Remove(ctx context.Context, containerID string) error {
	r.mu.Lock()
	delete(r.stdins, containerID)
	delete(r.runOutputs, containerID)
	r.mu.Unlock()

	cmd := exec.CommandContext(ctx, "docker", "rm", "-f", containerID)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("docker rm -f %s failed: %w (%s)", containerID, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func formatTruncatedStderr(raw string, truncated bool) string {
	s := strings.TrimSpace(raw)
	if truncated {
		return s + " [stderr truncated]"
	}
	return s
}

type limitedWriter struct {
	w         io.Writer
	limit     int64
	written   int64
	truncated bool
}

func newLimitedWriter(w io.Writer, limit int64) (*limitedWriter, error) {
	if limit < 0 {
		return nil, fmt.Errorf("limitedWriter limit must be >= 0, got %d", limit)
	}
	return &limitedWriter{w: w, limit: limit}, nil
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.limit < 0 {
		return 0, fmt.Errorf("limitedWriter limit must be >= 0, got %d", l.limit)
	}
	if len(p) == 0 {
		return 0, nil
	}
	rem := l.limit - l.written
	if rem <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if int64(len(p)) > rem {
		n, err := l.w.Write(p[:rem])
		l.written += int64(n)
		if err != nil {
			// Underlying write error takes precedence over truncation flag.
			return n, err
		}
		l.truncated = true
		return len(p), nil
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}
