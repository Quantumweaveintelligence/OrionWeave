package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

// ErrSandboxFatal indicates a sandbox/VerifyClean failure that must halt the recon chain.
var ErrSandboxFatal = errors.New("sandbox fatal error")

// AssetKind classifies a discovered asset in the recon chain.
type AssetKind string

const (
	AssetDomain AssetKind = "domain"
	AssetIP     AssetKind = "ip"
	AssetURL    AssetKind = "url"
)

// AssetDecision is the scope-gate outcome for a discovered asset.
type AssetDecision string

const (
	DecisionAllowed           AssetDecision = "allowed"
	DecisionBlocked           AssetDecision = "blocked"
	DecisionQueuedForApproval AssetDecision = "queued_for_approval"
	DecisionSharedCDN         AssetDecision = "shared_cdn"
)

// ScopedAsset records a discovered asset, its provenance, and its scope decision.
type ScopedAsset struct {
	Value      string        `json:"value"`
	Kind       AssetKind     `json:"kind"`
	SourceTool string        `json:"source_tool"`
	Decision   AssetDecision `json:"decision"`
	Reason     string        `json:"reason"`
	Timestamp  time.Time     `json:"timestamp"`
}

// ReconStepResult records the outcome of one recon stage.
type ReconStepResult struct {
	Tool    string `json:"tool"`
	Status  string `json:"status"` // "completed", "failed", "skipped"
	Detail  string `json:"detail,omitempty"`
	Targets int    `json:"targets"`
}

// ReconStepOutput holds structured discoveries returned by a tool step adapter.
type ReconStepOutput struct {
	Domains     []string
	ResolvedIPs map[string][]string // domain -> IP strings
	CNAMEs      map[string][]string // domain -> CNAME targets
	SharedCDNs  map[string]bool     // ip -> true if shared CDN
	OpenPorts   map[string][]int    // ip -> open ports
	CertSANs    []string
	URLs        []string
	Obs         []contracts.Observation
}

// ScopeGate evaluates whether a discovered asset is allowed under the engagement scope.
type ScopeGate interface {
	IsHostAllowed(ctx context.Context, host string, scope contracts.ScopeRecord) (AssetDecision, string)
	IsURLAllowed(ctx context.Context, rawURL string, scope contracts.ScopeRecord) (AssetDecision, string)
}

// ReconStepRunner executes one recon stage tool against validated targets.
type ReconStepRunner interface {
	RunStep(ctx context.Context, tool string, targets []string, ports []int, scope contracts.ScopeRecord) (ReconStepOutput, error)
}

// ReconConfig bounds pivot expansion and execution time.
type ReconConfig struct {
	MaxAssets     int
	MaxPivotDepth int
	NowFn         func() time.Time
}

const (
	defaultMaxAssets       = 500
	defaultMaxPivotDepth   = 2
	defaultMaxAuditEntries = 5000
	defaultMaxObservations = 10000
)

// ReconOrchestrator runs the 7-step Phase 2 recon chain with a scope check on every discovery.
type ReconOrchestrator struct {
	gate   ScopeGate
	runner ReconStepRunner
	cfg    ReconConfig
}

// ReconResult is the complete output and audit trail of a recon chain run.
type ReconResult struct {
	Allowed           []ScopedAsset           `json:"allowed"`
	Blocked           []ScopedAsset           `json:"blocked"`
	QueuedForApproval []ScopedAsset           `json:"queued_for_approval"`
	SharedCDN         []ScopedAsset           `json:"shared_cdn"`
	Observations      []contracts.Observation `json:"observations"`
	StepResults       []ReconStepResult       `json:"step_results"`
	AuditLog          []ScopedAsset           `json:"audit_log"`
}

func NewReconOrchestrator(gate ScopeGate, runner ReconStepRunner, cfg ReconConfig) *ReconOrchestrator {
	if cfg.MaxAssets <= 0 {
		cfg.MaxAssets = defaultMaxAssets
	}
	if cfg.MaxPivotDepth <= 0 {
		cfg.MaxPivotDepth = defaultMaxPivotDepth
	}
	if cfg.NowFn == nil {
		cfg.NowFn = func() time.Time { return time.Now().UTC() }
	}
	return &ReconOrchestrator{gate: gate, runner: runner, cfg: cfg}
}

func (o *ReconOrchestrator) record(res *ReconResult, seen map[string]struct{}, kind AssetKind, value, source string, decision AssetDecision, reason string) bool {
	if len(res.AuditLog) >= defaultMaxAuditEntries {
		return false
	}
	keyPrefix := string(kind)
	if decision == DecisionSharedCDN {
		keyPrefix = "cdn"
	}
	key := keyPrefix + ":" + strings.ToLower(value)
	if _, dup := seen[key]; dup {
		return false
	}
	seen[key] = struct{}{}
	entry := ScopedAsset{
		Value:      value,
		Kind:       kind,
		SourceTool: source,
		Decision:   decision,
		Reason:     reason,
		Timestamp:  o.cfg.NowFn(),
	}
	res.AuditLog = append(res.AuditLog, entry)
	switch decision {
	case DecisionAllowed:
		res.Allowed = append(res.Allowed, entry)
	case DecisionQueuedForApproval:
		res.QueuedForApproval = append(res.QueuedForApproval, entry)
	case DecisionSharedCDN:
		res.SharedCDN = append(res.SharedCDN, entry)
	default:
		res.Blocked = append(res.Blocked, entry)
	}
	return true
}

func decodeIteratively(s string, unescape func(string) (string, error)) string {
	cur := s
	for i := 0; i < 3; i++ {
		next, err := unescape(cur)
		if err != nil || next == cur {
			break
		}
		cur = next
	}
	return cur
}

func isDangerousURL(rawURL string, dangerous []string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	cleanPath := strings.ToLower(path.Clean("/" + decodeIteratively(u.Path, url.PathUnescape)))
	cleanQuery := strings.ToLower(decodeIteratively(u.RawQuery, url.QueryUnescape))
	cleanFull := strings.ToLower(decodeIteratively(rawURL, url.QueryUnescape))
	for _, d := range dangerous {
		dl := strings.ToLower(strings.TrimSpace(d))
		if dl == "" {
			continue
		}
		dlBare := strings.TrimPrefix(dl, "/")
		if strings.Contains(cleanPath, dl) || strings.Contains(cleanQuery, dl) ||
			(dlBare != "" && strings.Contains(cleanQuery, dlBare)) || strings.Contains(cleanFull, dl) {
			return true
		}
	}
	return false
}

func (o *ReconOrchestrator) checkAndRecordDomain(ctx context.Context, res *ReconResult, seen map[string]struct{}, scope contracts.ScopeRecord, raw, source string, allowedDomains *[]string) {
	if len(res.Allowed) >= o.cfg.MaxAssets {
		o.record(res, seen, AssetDomain, raw, source, DecisionBlocked, "pivot cap reached (max_assets)")
		return
	}
	domain, err := ValidateDomain(raw)
	if err != nil {
		o.record(res, seen, AssetDomain, raw, source, DecisionBlocked, fmt.Sprintf("invalid domain: %v", err))
		return
	}
	dec, reason := o.gate.IsHostAllowed(ctx, domain, scope)
	// Wildcard policy safety: default to queued_for_approval unless scope explicitly allows auto_include.
	if dec == DecisionQueuedForApproval && scope.InScope.WildcardPolicy == "auto_include" {
		dec = DecisionAllowed
		reason = "wildcard auto_include policy"
	}
	if o.record(res, seen, AssetDomain, domain, source, dec, reason) && dec == DecisionAllowed {
		*allowedDomains = append(*allowedDomains, domain)
	}
}

func (o *ReconOrchestrator) checkAndRecordIP(res *ReconResult, seen map[string]struct{}, scope contracts.ScopeRecord, rawIP, source string, allowedIPs *[]string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		o.record(res, seen, AssetIP, rawIP, source, DecisionBlocked, "invalid IP address")
		return
	}
	unmapped := addr.Unmap()
	if unmapped.Is6() && !allowsIPv6(scope.InScope.IPVersions) {
		o.record(res, seen, AssetIP, addr.String(), source, DecisionBlocked, "IPv6 out of scope")
		return
	}
	if isDeniedOrNonPublicIP(addr) {
		o.record(res, seen, AssetIP, addr.String(), source, DecisionBlocked, "SSRF guard: non-public/mapped/reserved IP")
		return
	}
	if len(res.Allowed) >= o.cfg.MaxAssets {
		o.record(res, seen, AssetIP, unmapped.String(), source, DecisionBlocked, "pivot cap reached (max_assets)")
		return
	}
	if o.record(res, seen, AssetIP, unmapped.String(), source, DecisionAllowed, "public resolved IP") {
		*allowedIPs = append(*allowedIPs, unmapped.String())
	}
}

func (o *ReconOrchestrator) checkAndRecordURL(ctx context.Context, res *ReconResult, seen map[string]struct{}, scope contracts.ScopeRecord, rawURL, source string, allowedURLs *[]string) {
	if len(res.Allowed) >= o.cfg.MaxAssets {
		o.record(res, seen, AssetURL, rawURL, source, DecisionBlocked, "pivot cap reached (max_assets)")
		return
	}
	cleanURL, err := ValidateURL(rawURL)
	if err != nil {
		o.record(res, seen, AssetURL, rawURL, source, DecisionBlocked, fmt.Sprintf("invalid URL: %v", err))
		return
	}
	if isDangerousURL(cleanURL, scope.OutOfScope.DangerousURLs) {
		o.record(res, seen, AssetURL, cleanURL, source, DecisionBlocked, "matches dangerous_urls exclusion")
		return
	}
	u, err := url.Parse(cleanURL)
	if err != nil {
		o.record(res, seen, AssetURL, cleanURL, source, DecisionBlocked, "invalid parsed URL")
		return
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		unmapped := ip.Unmap()
		if unmapped.Is6() && !allowsIPv6(scope.InScope.IPVersions) {
			o.record(res, seen, AssetURL, cleanURL, source, DecisionBlocked, "IPv6 URL host out of scope")
			return
		}
		if isDeniedOrNonPublicIP(ip) {
			o.record(res, seen, AssetURL, cleanURL, source, DecisionBlocked, "SSRF guard: non-public URL host")
			return
		}
	}
	dec, reason := o.gate.IsURLAllowed(ctx, cleanURL, scope)
	if o.record(res, seen, AssetURL, cleanURL, source, dec, reason) && dec == DecisionAllowed {
		*allowedURLs = append(*allowedURLs, cleanURL)
	}
}

func allowsIPv6(versions []int) bool {
	for _, v := range versions {
		if v == 6 {
			return true
		}
	}
	return false
}

// Run executes the recon chain in fixed order:
// subfinder -> dnsx -> cdncheck -> naabu -> tlsx -> httpx -> katana.
func (o *ReconOrchestrator) Run(ctx context.Context, scope contracts.ScopeRecord) (ReconResult, error) {
	var res ReconResult
	seen := make(map[string]struct{})
	var allowedDomains []string
	var allowedIPs []string
	var directIPs []string
	var allowedURLs []string
	ports := scope.InScope.Ports
	if len(ports) == 0 {
		ports = []int{80, 443}
	}

	for _, h := range scope.InScope.Hosts {
		o.checkAndRecordDomain(ctx, &res, seen, scope, h, "scope", &allowedDomains)
	}

	runStep := func(tool string, targets []string, stepPorts []int) (ReconStepOutput, bool, error) {
		if len(targets) == 0 {
			res.StepResults = append(res.StepResults, ReconStepResult{Tool: tool, Status: "skipped", Detail: "no in-scope targets"})
			return ReconStepOutput{}, false, nil
		}
		out, err := o.runner.RunStep(ctx, tool, targets, stepPorts, scope)
		if err != nil {
			res.StepResults = append(res.StepResults, ReconStepResult{Tool: tool, Status: "failed", Detail: err.Error(), Targets: len(targets)})
			if errors.Is(err, ErrSandboxFatal) {
				return ReconStepOutput{}, false, err
			}
			return ReconStepOutput{}, false, nil
		}
		if remain := defaultMaxObservations - len(res.Observations); remain > 0 {
			if len(out.Obs) > remain {
				res.Observations = append(res.Observations, out.Obs[:remain]...)
			} else {
				res.Observations = append(res.Observations, out.Obs...)
			}
		}
		res.StepResults = append(res.StepResults, ReconStepResult{Tool: tool, Status: "completed", Targets: len(targets)})
		return out, true, nil
	}

	// 1. subfinder (passive, intel profile)
	if out, ok, err := runStep("subfinder", append([]string(nil), allowedDomains...), nil); err != nil {
		return res, err
	} else if ok {
		for _, d := range out.Domains {
			o.checkAndRecordDomain(ctx, &res, seen, scope, d, "subfinder", &allowedDomains)
		}
	}

	// 2. dnsx (safe-active, pinned DNS + CNAME check)
	if out, ok, err := runStep("dnsx", append([]string(nil), allowedDomains...), nil); err != nil {
		return res, err
	} else if ok {
		blockedCNAMEHosts := make(map[string]string)
		for domain, cnames := range out.CNAMEs {
			for _, cname := range cnames {
				cleanCNAME, verr := ValidateDomain(cname)
				if verr != nil {
					o.record(&res, seen, AssetDomain, cname, "dnsx:cname:"+domain, DecisionBlocked, "invalid CNAME: "+verr.Error())
					blockedCNAMEHosts[strings.ToLower(domain)] = "invalid CNAME target"
					continue
				}
				dec, reason := o.gate.IsHostAllowed(ctx, cleanCNAME, scope)
				if dec != DecisionAllowed {
					o.record(&res, seen, AssetDomain, cleanCNAME, "dnsx:cname:"+domain, DecisionBlocked, "CNAME out of scope: "+reason)
					blockedCNAMEHosts[strings.ToLower(domain)] = "CNAME points out of scope"
				}
			}
		}
		for domain, ips := range out.ResolvedIPs {
			if cnameReason, blocked := blockedCNAMEHosts[strings.ToLower(domain)]; blocked {
				for _, ip := range ips {
					o.record(&res, seen, AssetIP, ip, "dnsx:"+domain, DecisionBlocked, cnameReason)
				}
				continue
			}
			if dec, reason := o.gate.IsHostAllowed(ctx, domain, scope); dec != DecisionAllowed {
				for _, ip := range ips {
					o.record(&res, seen, AssetIP, ip, "dnsx:"+domain, DecisionBlocked, "host out of scope: "+reason)
				}
				continue
			}
			for _, ip := range ips {
				o.checkAndRecordIP(&res, seen, scope, ip, "dnsx", &allowedIPs)
			}
		}
	}

	// 3. cdncheck (passive, offline) — fail closed on error so unverified CDN IPs are never port-scanned.
	if out, ok, err := runStep("cdncheck", append([]string(nil), allowedIPs...), nil); err != nil {
		return res, err
	} else if ok {
		for _, ip := range allowedIPs {
			if out.SharedCDNs[ip] {
				o.record(&res, seen, AssetIP, ip, "cdncheck", DecisionSharedCDN, "shared CDN IP excluded from aggressive port scan")
			} else {
				directIPs = append(directIPs, ip)
			}
		}
	}

	// 4. naabu (safe-active, IP-only, direct non-CDN IPs)
	openPortTargets := make(map[string][]int)
	if out, ok, err := runStep("naabu", directIPs, ports); err != nil {
		return res, err
	} else if ok {
		for ip, ps := range out.OpenPorts {
			openPortTargets[ip] = ps
		}
	}

	// 5. tlsx (safe-active, TLS passthrough; never fall back to shared CDN IPs)
	if out, ok, err := runStep("tlsx", directIPs, ports); err != nil {
		return res, err
	} else if ok {
		for _, san := range out.CertSANs {
			o.checkAndRecordDomain(ctx, &res, seen, scope, san, "tlsx", &allowedDomains)
		}
	}

	// 6. httpx (safe-active, speaks_http)
	var httpCandidates []string
	for _, d := range allowedDomains {
		if len(httpCandidates) >= o.cfg.MaxAssets {
			break
		}
		httpCandidates = append(httpCandidates, "https://"+d)
	}
	for ip, ps := range openPortTargets {
		for _, p := range ps {
			if len(httpCandidates) >= o.cfg.MaxAssets {
				break
			}
			scheme := "http"
			if p == 443 || p == 8443 {
				scheme = "https"
			}
			httpCandidates = append(httpCandidates, scheme+"://"+net.JoinHostPort(ip, strconv.Itoa(p)))
		}
	}
	if out, ok, err := runStep("httpx", httpCandidates, ports); err != nil {
		return res, err
	} else if ok {
		for _, u := range out.URLs {
			o.checkAndRecordURL(ctx, &res, seen, scope, u, "httpx", &allowedURLs)
		}
	}

	// 7. katana (safe-active, speaks_http; re-check every discovered URL + dangerous URLs)
	if out, ok, err := runStep("katana", append([]string(nil), allowedURLs...), ports); err != nil {
		return res, err
	} else if ok {
		for _, u := range out.URLs {
			o.checkAndRecordURL(ctx, &res, seen, scope, u, "katana", &allowedURLs)
		}
	}

	return res, nil
}
