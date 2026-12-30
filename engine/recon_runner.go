package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const defaultReconMaxLineBytes = 1024 * 1024 // 1 MiB per JSONL line

// ControllerReconStepRunner routes every recon tool step through JobController.RunJob
// so all steps execute inside the Phase 1 sandbox (flock, ow-br-* bridge, nftables
// allowlist/intel profile, pinned DNS, transparent proxy, Abort, Teardown, VerifyClean).
type ControllerReconStepRunner struct {
	controller  *JobController
	loader      *ManifestLoader
	AdaptersDir string
	jobPrefix   string
	pinnedDNS   map[string][]string
	seq         int
}

func NewControllerReconStepRunner(controller *JobController, loader *ManifestLoader, jobPrefix string, pinnedDNS map[string][]string) *ControllerReconStepRunner {
	if jobPrefix == "" {
		jobPrefix = "recon"
	}
	return &ControllerReconStepRunner{
		controller: controller,
		loader:     loader,
		jobPrefix:  jobPrefix,
		pinnedDNS:  pinnedDNS,
	}
}

func (r *ControllerReconStepRunner) RunStep(ctx context.Context, tool string, targets []ScopedAsset, stepPorts []int, scope contracts.ScopeRecord) (ReconStepOutput, error) {
	if (strings.EqualFold(tool, "testssl") || strings.EqualFold(tool, "sslyze")) && len(stepPorts) > 0 {
		scope.InScope.Ports = append([]int(nil), stepPorts...)
	}
	m, err := r.loader.Load(tool)
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("load manifest %s: %w", tool, err)
	}
	scopeHash, err := scope.SHA256()
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("hash scope for %s: %w", tool, err)
	}

	rawTargets := make([]string, len(targets))
	for i, a := range targets {
		rawTargets[i] = a.Value
	}

	r.seq++
	jobID := fmt.Sprintf("%s-%s-%d", r.jobPrefix, tool, r.seq)
	if len(jobID) > 32 {
		jobID = jobID[:32]
	}

	job := contracts.ScanJob{
		Version:      "1.1.0",
		JobID:        jobID,
		EngagementID: scope.EngagementID,
		Tool:         tool,
		ToolVersion:  m.EffectiveToolVersion(),
		Tier:         m.Tier,
		ScopeSHA256:  scopeHash,
		PinnedDNS:    r.pinnedDNS,
		Targets:      rawTargets,
	}

	rawOut, err := r.controller.RunJob(ctx, job, scope)
	if err != nil {
		stats, haveStats := r.controller.ProxyTrafficForJob(jobID)
		if strings.EqualFold(tool, "nuclei") && haveStats {
			return ReconStepOutput{ToolVersion: job.ToolVersion, ProxyTraffic: stats}, fmt.Errorf("controller run %s: %w", tool, err)
		}
		return ReconStepOutput{ToolVersion: job.ToolVersion}, fmt.Errorf("controller run %s: %w", tool, err)
	}
	var parsed ReconStepOutput
	if strings.EqualFold(tool, "testssl") || strings.EqualFold(tool, "sslyze") {
		parsed, err = r.parseTLSAdapterOutput(ctx, strings.ToLower(tool), rawOut, job)
	} else {
		parsed, err = parseReconStepOutput(tool, bytes.NewReader(rawOut))
	}
	if err != nil {
		return ReconStepOutput{ToolVersion: job.ToolVersion}, err
	}
	stats, haveStats := r.controller.ProxyTrafficForJob(jobID)
	if strings.EqualFold(tool, "nuclei") && !haveStats {
		return ReconStepOutput{ToolVersion: job.ToolVersion}, errors.New("Nuclei job completed without proxy route statistics")
	}
	parsed.ToolVersion = job.ToolVersion
	parsed.ProxyTraffic = stats
	return parsed, nil
}

func parseReconStepOutput(tool string, r io.Reader) (ReconStepOutput, error) {
	var out ReconStepOutput
	out.ResolvedIPs = make(map[string][]string)
	out.CNAMEs = make(map[string][]string)
	out.SharedCDNs = make(map[string]bool)
	out.OpenPorts = make(map[string][]int)
	out.TLSPorts = make(map[string][]int)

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
			hostIP, _ := rec["host"].(string)
			if _, err := netip.ParseAddr(hostIP); err != nil {
				hostIP, _ = rec["ip"].(string)
			}
			if addr, err := netip.ParseAddr(hostIP); err == nil {
				if port := toPort(rec["port"]); port > 0 {
					ipStr := addr.Unmap().String()
					out.TLSPorts[ipStr] = append(out.TLSPorts[ipStr], port)
				}
			}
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

func (r *ControllerReconStepRunner) resolveAdaptersDir() (string, error) {
	if r.AdaptersDir != "" {
		return r.AdaptersDir, nil
	}
	for _, cand := range []string{"adapters", "../adapters"} {
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			abs, err := filepath.Abs(cand)
			if err == nil {
				return abs, nil
			}
			return cand, nil
		}
	}
	return "", errors.New("adapters directory not found")
}

func (r *ControllerReconStepRunner) parseTLSAdapterOutput(ctx context.Context, tool string, rawOut []byte, job contracts.ScanJob) (ReconStepOutput, error) {
	if len(bytes.TrimSpace(rawOut)) == 0 {
		return ReconStepOutput{}, fmt.Errorf("%s adapter: empty output", tool)
	}
	adaptersDir, err := r.resolveAdaptersDir()
	if err != nil {
		return ReconStepOutput{}, err
	}
	contractsPy := filepath.Join(filepath.Dir(adaptersDir), "contracts", "python")

	tmpFile, err := os.CreateTemp("", fmt.Sprintf("orionweave-%s-*.json", tool))
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("create %s temp output: %w", tool, err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return ReconStepOutput{}, fmt.Errorf("chmod %s temp output: %w", tool, err)
	}
	if _, err := tmpFile.Write(rawOut); err != nil {
		_ = tmpFile.Close()
		return ReconStepOutput{}, fmt.Errorf("write %s temp output: %w", tool, err)
	}
	if err := tmpFile.Close(); err != nil {
		return ReconStepOutput{}, fmt.Errorf("close %s temp output: %w", tool, err)
	}

	jobJSON, err := json.Marshal(job)
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("marshal job for %s adapter: %w", tool, err)
	}

	pyBin := os.Getenv("ORIONWEAVE_PYTHON")
	if pyBin == "" {
		pyBin = "python3"
	}
	adapterCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	module := tool + "_adapter"
	pyScript := "import json, pathlib, sys; " +
		"from orionweave_contracts import ScanJob; " +
		"import " + module + " as a; " +
		"job = ScanJob.model_validate_json(sys.argv[2]); " +
		"obs = a.parse(pathlib.Path(sys.argv[1]), job); " +
		"print(json.dumps([o.model_dump(mode='json') for o in obs]))"

	cmd := exec.CommandContext(adapterCtx, pyBin, "-c", pyScript, tmpPath, string(jobJSON))
	// Minimal sanitized environment: avoid leaking host secrets/tokens into parser.
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"PYTHONPATH=" + contractsPy + string(os.PathListSeparator) + adaptersDir,
	}
	if runtime.GOOS == "windows" {
		if sr := os.Getenv("SYSTEMROOT"); sr != "" {
			env = append(env, "SYSTEMROOT="+sr)
		}
	}
	cmd.Env = env

	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("%s adapter failed: %w: %s", tool, err, strings.TrimSpace(string(outBytes)))
	}
	var obs []contracts.Observation
	if err := json.Unmarshal(outBytes, &obs); err != nil {
		return ReconStepOutput{}, fmt.Errorf("decode %s adapter observations: %w", tool, err)
	}
	return ReconStepOutput{Obs: obs}, nil
}
