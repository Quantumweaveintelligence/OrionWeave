package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const defaultReconMaxLineBytes = 1024 * 1024 // 1 MiB per JSONL line

// ControllerReconStepRunner routes every recon tool step through JobController.RunJob
// so all steps execute inside the Phase 1 sandbox (flock, ow-br-* bridge, nftables
// allowlist/intel profile, pinned DNS, transparent proxy, Abort, Teardown, VerifyClean).
type ControllerReconStepRunner struct {
	controller *JobController
	loader     *ManifestLoader
	jobPrefix  string
	pinnedDNS  map[string][]string
	seq        int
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

func (r *ControllerReconStepRunner) RunStep(ctx context.Context, tool string, targets []ScopedAsset, _ []int, scope contracts.ScopeRecord) (ReconStepOutput, error) {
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
		Version:      "1.0.0",
		JobID:        jobID,
		EngagementID: scope.EngagementID,
		Tool:         tool,
		Tier:         m.Tier,
		ScopeSHA256:  scopeHash,
		PinnedDNS:    r.pinnedDNS,
		Targets:      rawTargets,
	}

	rawOut, err := r.controller.RunJob(ctx, job, scope)
	if err != nil {
		return ReconStepOutput{}, fmt.Errorf("controller run %s: %w", tool, err)
	}
	return parseReconStepOutput(tool, bytes.NewReader(rawOut))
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
