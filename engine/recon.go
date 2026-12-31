package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const genesisAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEntry wraps a ScopedAsset in a SHA-256 hash chain bound to a recon RunID.
type AuditEntry struct {
	RunID     string      `json:"run_id"`
	Seq       int         `json:"seq"`
	PrevHash  string      `json:"prev_hash"`
	EntryHash string      `json:"entry_hash"`
	Asset     ScopedAsset `json:"asset"`
}

func computeAuditHash(runID string, seq int, prevHash string, asset ScopedAsset) string {
	payload, _ := json.Marshal(struct {
		RunID    string      `json:"run_id"`
		Seq      int         `json:"seq"`
		PrevHash string      `json:"prev_hash"`
		Asset    ScopedAsset `json:"asset"`
	}{RunID: runID, Seq: seq, PrevHash: prevHash, Asset: asset})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// VerifyAuditChain checks sequence continuity and SHA-256 hash links for a recon audit log.
func VerifyAuditChain(entries []AuditEntry) error {
	prev := genesisAuditHash
	var runID string
	for i, e := range entries {
		if i == 0 {
			runID = e.RunID
		} else if e.RunID != runID {
			return fmt.Errorf("audit entry %d run_id mismatch: got %q want %q", i, e.RunID, runID)
		}
		if e.Seq != i {
			return fmt.Errorf("audit entry %d seq mismatch: got %d", i, e.Seq)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("audit entry %d prev_hash broken", i)
		}
		want := computeAuditHash(e.RunID, e.Seq, e.PrevHash, e.Asset)
		if e.EntryHash != want {
			return fmt.Errorf("audit entry %d entry_hash tampered", i)
		}
		prev = e.EntryHash
	}
	return nil
}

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
	Tool        string `json:"tool"`
	ToolVersion string `json:"tool_version,omitempty"`
	Status      string `json:"status"` // "completed", "failed", "skipped"
	Detail      string `json:"detail,omitempty"`
	Targets     int    `json:"targets"`
}

// ReconStepOutput holds structured discoveries returned by a tool step adapter.
type ReconStepOutput struct {
	ToolVersion  string `json:"tool_version,omitempty"`
	Domains      []string
	ResolvedIPs  map[string][]string // domain -> IP strings
	CNAMEs       map[string][]string // domain -> CNAME targets
	SharedCDNs   map[string]bool     // ip -> true if shared CDN
	OpenPorts    map[string][]int    // ip -> open ports
	TLSPorts     map[string][]int    // ip -> confirmed TLS ports
	CertSANs     []string
	URLs         []string
	Obs          []contracts.Observation
	ProxyTraffic contracts.ProxyTrafficStats `json:"proxy_traffic"`
}

// ScopeGate evaluates whether a discovered asset is allowed under the engagement scope.
type ScopeGate interface {
	IsHostAllowed(ctx context.Context, host string, scope contracts.ScopeRecord) (AssetDecision, string)
	IsURLAllowed(ctx context.Context, rawURL string, scope contracts.ScopeRecord) (AssetDecision, string)
}

// ReconStepRunner executes one recon stage tool against scope-checked ScopedAsset targets.
type ReconStepRunner interface {
	RunStep(ctx context.Context, tool string, targets []ScopedAsset, ports []int, scope contracts.ScopeRecord) (ReconStepOutput, error)
}

// ReconConfig bounds pivot expansion and execution time.
type ReconConfig struct {
	RunID         string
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
	RunID             string                  `json:"run_id"`
	Allowed           []ScopedAsset           `json:"allowed"`
	Blocked           []ScopedAsset           `json:"blocked"`
	QueuedForApproval []ScopedAsset           `json:"queued_for_approval"`
	SharedCDN         []ScopedAsset           `json:"shared_cdn"`
	Observations      []contracts.Observation `json:"observations"`
	StepResults       []ReconStepResult       `json:"step_results"`
	AuditLog          []AuditEntry            `json:"audit_log"`
}

// HasFailedSteps reports whether any step in the recon run failed.
func (r ReconResult) HasFailedSteps() bool {
	for _, s := range r.StepResults {
		if s.Status == "failed" {
			return true
		}
	}
	return false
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
	if cfg.RunID == "" {
		cfg.RunID = fmt.Sprintf("recon-%d", cfg.NowFn().UnixNano())
	}
	return &ReconOrchestrator{gate: gate, runner: runner, cfg: cfg}
}

func (o *ReconOrchestrator) record(res *ReconResult, seen map[string]struct{}, kind AssetKind, value, source string, decision AssetDecision, reason string) (ScopedAsset, bool) {
	if len(res.AuditLog) >= defaultMaxAuditEntries {
		return ScopedAsset{}, false
	}
	keyPrefix := string(kind)
	if decision == DecisionSharedCDN {
		keyPrefix = "cdn"
	}
	key := keyPrefix + ":" + strings.ToLower(value)
	if _, dup := seen[key]; dup {
		return ScopedAsset{}, false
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
	prevHash := genesisAuditHash
	if n := len(res.AuditLog); n > 0 {
		prevHash = res.AuditLog[n-1].EntryHash
	}
	seq := len(res.AuditLog)
	res.AuditLog = append(res.AuditLog, AuditEntry{
		RunID:     res.RunID,
		Seq:       seq,
		PrevHash:  prevHash,
		EntryHash: computeAuditHash(res.RunID, seq, prevHash, entry),
		Asset:     entry,
	})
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
	return entry, true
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

func (o *ReconOrchestrator) checkAndRecordDomain(ctx context.Context, res *ReconResult, seen map[string]struct{}, scope contracts.ScopeRecord, raw, source string, allowedDomains *[]ScopedAsset) {
	if len(res.Allowed) >= o.cfg.MaxAssets {
		o.record(res, seen, AssetDomain, raw, source, DecisionBlocked, "pivot cap reached (max_assets)")
		return
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		unmapped := ip.WithZone("").Unmap()
		if matched, cidr := ipInExcludedCIDRs(unmapped, scope.OutOfScope.CIDRs); matched {
			o.record(res, seen, AssetIP, unmapped.String(), source, DecisionBlocked, fmt.Sprintf("IP in out_of_scope.cidrs (%s)", cidr))
			return
		}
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
	if asset, ok := o.record(res, seen, AssetDomain, domain, source, dec, reason); ok && dec == DecisionAllowed {
		*allowedDomains = append(*allowedDomains, asset)
	}
}

func (o *ReconOrchestrator) checkAndRecordIP(res *ReconResult, seen map[string]struct{}, scope contracts.ScopeRecord, rawIP, source string, allowedIPs *[]ScopedAsset) {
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
	if matched, cidr := ipInExcludedCIDRs(unmapped, scope.OutOfScope.CIDRs); matched {
		o.record(res, seen, AssetIP, unmapped.String(), source, DecisionBlocked, fmt.Sprintf("IP in out_of_scope.cidrs (%s)", cidr))
		return
	}
	if len(res.Allowed) >= o.cfg.MaxAssets {
		o.record(res, seen, AssetIP, unmapped.String(), source, DecisionBlocked, "pivot cap reached (max_assets)")
		return
	}
	if asset, ok := o.record(res, seen, AssetIP, unmapped.String(), source, DecisionAllowed, "public resolved IP"); ok {
		*allowedIPs = append(*allowedIPs, asset)
	}
}

func (o *ReconOrchestrator) checkAndRecordURL(ctx context.Context, res *ReconResult, seen map[string]struct{}, scope contracts.ScopeRecord, rawURL, source string, allowedURLs *[]ScopedAsset) {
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
		if matched, cidr := ipInExcludedCIDRs(unmapped, scope.OutOfScope.CIDRs); matched {
			o.record(res, seen, AssetURL, cleanURL, source, DecisionBlocked, fmt.Sprintf("URL host IP in out_of_scope.cidrs (%s)", cidr))
			return
		}
	}
	dec, reason := o.gate.IsURLAllowed(ctx, cleanURL, scope)
	if asset, ok := o.record(res, seen, AssetURL, cleanURL, source, dec, reason); ok && dec == DecisionAllowed {
		*allowedURLs = append(*allowedURLs, asset)
	}
}

func ipInExcludedCIDRs(addr netip.Addr, cidrs []string) (bool, string) {
	addr = addr.WithZone("").Unmap()
	for _, raw := range cidrs {
		p, err := contracts.ParseStrictCIDR(raw)
		if err != nil {
			return true, raw
		}
		if p.Contains(addr) {
			return true, p.String()
		}
	}
	return false, ""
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
	res := ReconResult{RunID: o.cfg.RunID}
	seen := make(map[string]struct{})
	var allowedDomains []ScopedAsset
	var allowedIPs []ScopedAsset
	var directIPs []ScopedAsset
	var allowedURLs []ScopedAsset
	ports := scope.InScope.Ports
	if len(ports) == 0 {
		ports = []int{80, 443}
	}

	for _, h := range scope.InScope.Hosts {
		o.checkAndRecordDomain(ctx, &res, seen, scope, h, "scope", &allowedDomains)
	}

	runStep := func(tool string, targets []ScopedAsset, stepPorts []int) (ReconStepOutput, bool, error) {
		if len(targets) == 0 {
			res.StepResults = append(res.StepResults, ReconStepResult{Tool: tool, Status: "skipped", Detail: "no in-scope targets"})
			return ReconStepOutput{}, false, nil
		}
		out, err := o.runner.RunStep(ctx, tool, targets, stepPorts, scope)
		if err != nil {
			res.StepResults = append(res.StepResults, ReconStepResult{Tool: tool, ToolVersion: out.ToolVersion, Status: "failed", Detail: err.Error(), Targets: len(targets)})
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
		res.StepResults = append(res.StepResults, ReconStepResult{Tool: tool, ToolVersion: out.ToolVersion, Status: "completed", Targets: len(targets)})
		return out, true, nil
	}

	// 1. subfinder (passive, intel profile) — requires explicit scope.AllowIntelEgress (default off).
	if !scope.AllowIntelEgress {
		res.StepResults = append(res.StepResults, ReconStepResult{
			Tool:   "subfinder",
			Status: "skipped",
			Detail: "allow_intel_egress is false (third-party intel sharing disabled by default)",
		})
	} else if out, ok, err := runStep("subfinder", append([]ScopedAsset(nil), allowedDomains...), nil); err != nil {
		return res, err
	} else if ok {
		for _, d := range out.Domains {
			o.checkAndRecordDomain(ctx, &res, seen, scope, d, "subfinder", &allowedDomains)
		}
	}

	// 2. dnsx (safe-active, pinned DNS + CNAME check)
	if out, ok, err := runStep("dnsx", append([]ScopedAsset(nil), allowedDomains...), nil); err != nil {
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
	if out, ok, err := runStep("cdncheck", append([]ScopedAsset(nil), allowedIPs...), nil); err != nil {
		return res, err
	} else if ok {
		for _, ipAsset := range allowedIPs {
			if out.SharedCDNs[ipAsset.Value] {
				o.record(&res, seen, AssetIP, ipAsset.Value, "cdncheck", DecisionSharedCDN, "shared CDN IP excluded from aggressive port scan")
				res.StepResults = append(res.StepResults, ReconStepResult{
					Tool:   "tls",
					Status: "not_scanned",
					Detail: "not scanned: shared CDN " + ipAsset.Value,
				})
			} else {
				directIPs = append(directIPs, ipAsset)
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
	directIPSet := make(map[string]bool, len(directIPs))
	for _, ipAsset := range directIPs {
		directIPSet[ipAsset.Value] = true
	}
	// 6-7. testssl & sslyze (safe-active, per confirmed TLS ip:port target)
	type tlsTarget struct {
		asset ScopedAsset
		port  int
	}
	var confirmedTLSTargets []tlsTarget
	seenTLSTarget := make(map[string]bool)
	tlsxFailed := false
	if len(directIPs) > 0 {
		out, ok, err := runStep("tlsx", directIPs, ports)
		if err != nil {
			return res, err
		}
		if !ok {
			tlsxFailed = true
		} else {
			for _, san := range out.CertSANs {
				o.checkAndRecordDomain(ctx, &res, seen, scope, san, "tlsx", &allowedDomains)
			}
			for ip, tports := range out.TLSPorts {
				if !directIPSet[ip] {
					continue
				}
				for _, p := range tports {
					targetStr := net.JoinHostPort(ip, strconv.Itoa(p))
					if seenTLSTarget[targetStr] {
						continue
					}
					seenTLSTarget[targetStr] = true
					confirmedTLSTargets = append(confirmedTLSTargets, tlsTarget{
						asset: ScopedAsset{
							Value:      ip,
							Kind:       AssetIP,
							SourceTool: "tlsx",
							Decision:   DecisionAllowed,
							Reason:     "confirmed TLS port",
							Timestamp:  o.cfg.NowFn(),
						},
						port: p,
					})
				}
			}
			sort.Slice(confirmedTLSTargets, func(i, j int) bool {
				if confirmedTLSTargets[i].asset.Value != confirmedTLSTargets[j].asset.Value {
					return confirmedTLSTargets[i].asset.Value < confirmedTLSTargets[j].asset.Value
				}
				return confirmedTLSTargets[i].port < confirmedTLSTargets[j].port
			})
		}
	}

	for _, tlsTool := range []string{"testssl", "sslyze"} {
		if tlsxFailed {
			res.StepResults = append(res.StepResults, ReconStepResult{
				Tool:   tlsTool,
				Status: "failed",
				Detail: "tlsx failed; cannot confirm TLS ports",
			})
			continue
		}
		if len(confirmedTLSTargets) == 0 {
			res.StepResults = append(res.StepResults, ReconStepResult{
				Tool:   tlsTool,
				Status: "not_scanned",
				Detail: "not scanned: no confirmed TLS port",
			})
			continue
		}
		for _, target := range confirmedTLSTargets {
			if _, _, err := runStep(tlsTool, []ScopedAsset{target.asset}, []int{target.port}); err != nil {
				return res, err
			}
		}
	}

	// 6. httpx (safe-active, speaks_http) — derive ScopedAsset candidates from already-scoped domains/IPs.
	var httpCandidates []ScopedAsset
	for _, d := range allowedDomains {
		if len(httpCandidates) >= o.cfg.MaxAssets {
			break
		}
		httpCandidates = append(httpCandidates, ScopedAsset{
			Value:      "https://" + d.Value,
			Kind:       AssetURL,
			SourceTool: "recon",
			Decision:   DecisionAllowed,
			Reason:     "derived from allowed domain",
			Timestamp:  o.cfg.NowFn(),
		})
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
			httpCandidates = append(httpCandidates, ScopedAsset{
				Value:      scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(p)),
				Kind:       AssetURL,
				SourceTool: "naabu",
				Decision:   DecisionAllowed,
				Reason:     "derived from allowed direct IP open port",
				Timestamp:  o.cfg.NowFn(),
			})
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
	if out, ok, err := runStep("katana", append([]ScopedAsset(nil), allowedURLs...), ports); err != nil {
		return res, err
	} else if ok {
		for _, u := range out.URLs {
			o.checkAndRecordURL(ctx, &res, seen, scope, u, "katana", &allowedURLs)
		}
	}

	return res, nil
}
