package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const (
	defaultReconMaxOutputBytes = 4 * 1024 * 1024 // 4 MiB stdout cap per step
	defaultReconMaxLineBytes   = 1024 * 1024     // 1 MiB per JSONL line
)

// DockerReconStepRunner is a concrete Docker-backed ReconStepRunner that runs
// pinned tool images with hardened flags and supports stdin input (e.g. dnsx).
type DockerReconStepRunner struct {
	loader      *ManifestLoader
	networkMode string // e.g. "container:<pauseID>", "host" (lab CI), or "none"
	runtime     string // e.g. "runsc" or "" (default runtime)
	jobID       string
	// ExtraArgs allows lab/CI overrides such as pointing dnsx at a local lab DNS server.
	ExtraArgs map[string][]string
}

func NewDockerReconStepRunner(loader *ManifestLoader, jobID, networkMode, runtime string) *DockerReconStepRunner {
	return &DockerReconStepRunner{
		loader:      loader,
		jobID:       jobID,
		networkMode: networkMode,
		runtime:     runtime,
	}
}

func buildStepCommand(m contracts.ToolManifest, targets []ScopedAsset, ports []int, rate int) ([]string, string, error) {
	u16Ports := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			u16Ports = append(u16Ports, uint16(p))
		}
	}

	rawTargets := make([]string, len(targets))
	for i, a := range targets {
		rawTargets[i] = a.Value
	}

	var (
		argv []string
		err  error
	)
	switch m.InputType {
	case "domains":
		argv, err = BuildDomainArgv(m, rawTargets, u16Ports, rate)
	case "urls":
		argv, err = BuildURLArgv(m, rawTargets, u16Ports, rate)
	case "hosts":
		addrs, perr := ParseTargets(rawTargets)
		if perr != nil {
			return nil, "", perr
		}
		argv, err = BuildArgv(m, addrs, u16Ports, rate)
	default:
		return nil, "", fmt.Errorf("unsupported input_type %q for tool %s", m.InputType, m.Name)
	}
	if err != nil {
		return nil, "", err
	}

	hasTargetSlot := false
	for _, tok := range m.CommandTemplate {
		if tok == "{{targets}}" {
			hasTargetSlot = true
			break
		}
	}
	stdin := ""
	if !hasTargetSlot && len(rawTargets) > 0 {
		stdin = strings.Join(rawTargets, "\n") + "\n"
	}
	return argv, stdin, nil
}

func (r *DockerReconStepRunner) RunStep(ctx context.Context, tool string, targets []ScopedAsset, ports []int, scope contracts.ScopeRecord) (ReconStepOutput, error) {
	m, err := r.loader.Load(tool)
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("load manifest %s: %w", tool, err)
	}

	rate := int(scope.Limits.MaxRPS)
	if rate < 1 {
		rate = 1
	}
	argv, stdin, err := buildStepCommand(m, targets, ports, rate)
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("build command for %s: %w", tool, err)
	}
	if extra := r.ExtraArgs[tool]; len(extra) > 0 {
		argv = append(argv, extra...)
	}

	network := r.networkMode
	if m.NetworkProfile == "offline" {
		network = "none"
	}

	dockerArgs := []string{
		"run", "--rm", "-i",
		"--network", network,
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--read-only",
		"--tmpfs", "/tmp:size=64m",
		"--pids-limit", "128",
		"-e", "HOME=/tmp",
		"--label", "orionweave.job=" + r.jobID,
	}
	if r.runtime != "" {
		dockerArgs = append(dockerArgs, "--runtime", r.runtime)
	}
	dockerArgs = append(dockerArgs, ImageRef(m))
	dockerArgs = append(dockerArgs, argv...)

	timeout := time.Duration(m.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 5*time.Minute {
		timeout = 5 * time.Minute
	}
	stepCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(stepCtx, "docker", dockerArgs...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, limit: defaultReconMaxOutputBytes}
	cmd.Stderr = &limitedWriter{w: &stderr, limit: 64 * 1024}

	if err := cmd.Run(); err != nil {
		return ReconStepOutput{}, fmt.Errorf("run %s failed: %w (stderr: %s)", tool, err, strings.TrimSpace(stderr.String()))
	}

	return parseReconStepOutput(tool, &stdout)
}

type limitedWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	rem := l.limit - l.written
	if rem <= 0 {
		return len(p), nil
	}
	chunk := p
	if int64(len(chunk)) > rem {
		chunk = chunk[:rem]
	}
	n, err := l.w.Write(chunk)
	l.written += int64(n)
	if err != nil {
		return n, err
	}
	return len(p), nil
}

func parseReconStepOutput(tool string, r io.Reader) (ReconStepOutput, error) {
	var out ReconStepOutput
	out.ResolvedIPs = make(map[string][]string)
	out.CNAMEs = make(map[string][]string)
	out.SharedCDNs = make(map[string]bool)
	out.OpenPorts = make(map[string][]int)

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), defaultReconMaxLineBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		switch tool {
		case "subfinder":
			if h, ok := rec["host"].(string); ok && h != "" {
				out.Domains = append(out.Domains, h)
			}
		case "dnsx":
			host, _ := rec["host"].(string)
			if host == "" {
				continue
			}
			for _, ip := range toStringSlice(rec["a"]) {
				out.ResolvedIPs[host] = append(out.ResolvedIPs[host], ip)
			}
			for _, ip := range toStringSlice(rec["aaaa"]) {
				out.ResolvedIPs[host] = append(out.ResolvedIPs[host], ip)
			}
			for _, cname := range toStringSlice(rec["cname"]) {
				out.CNAMEs[host] = append(out.CNAMEs[host], cname)
			}
		case "cdncheck":
			ip, _ := rec["input"].(string)
			if ip == "" {
				ip, _ = rec["ip"].(string)
			}
			if ip != "" {
				if isCDN, ok := rec["cdn"].(bool); ok && isCDN {
					out.SharedCDNs[ip] = true
				}
			}
		case "naabu":
			ip, _ := rec["ip"].(string)
			if ip == "" {
				ip, _ = rec["host"].(string)
			}
			if _, err := netip.ParseAddr(ip); err != nil {
				continue
			}
			if port := toPort(rec["port"]); port > 0 {
				out.OpenPorts[ip] = append(out.OpenPorts[ip], port)
			}
		case "tlsx":
			if cn, ok := rec["subject_cn"].(string); ok && cn != "" {
				out.CertSANs = append(out.CertSANs, cn)
			}
			out.CertSANs = append(out.CertSANs, toStringSlice(rec["subject_an"])...)
		case "httpx":
			if u, ok := rec["url"].(string); ok && u != "" {
				out.URLs = append(out.URLs, u)
			}
		case "katana":
			if req, ok := rec["request"].(map[string]any); ok {
				if ep, ok := req["endpoint"].(string); ok && ep != "" {
					out.URLs = append(out.URLs, ep)
				}
			} else if u, ok := rec["url"].(string); ok && u != "" {
				out.URLs = append(out.URLs, u)
			}
		}
	}
	return out, scanner.Err()
}

func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func toPort(v any) int {
	switch p := v.(type) {
	case float64:
		if p >= 1 && p <= 65535 {
			return int(p)
		}
	case string:
		if n, err := strconv.Atoi(p); err == nil && n >= 1 && n <= 65535 {
			return n
		}
	}
	return 0
}
