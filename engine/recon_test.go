package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

type fakeScopeGate struct {
	allowedHosts map[string]bool
	wildcardBase string
}

func (f *fakeScopeGate) IsHostAllowed(_ context.Context, host string, _ contracts.ScopeRecord) (AssetDecision, string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if f.allowedHosts[h] {
		return DecisionAllowed, "explicitly in scope"
	}
	if f.wildcardBase != "" && strings.HasSuffix(h, "."+f.wildcardBase) {
		return DecisionQueuedForApproval, "matched wildcard; pending approval"
	}
	return DecisionBlocked, "out of scope"
}

func (f *fakeScopeGate) IsURLAllowed(ctx context.Context, rawURL string, scope contracts.ScopeRecord) (AssetDecision, string) {
	if strings.Contains(rawURL, "evil.com") {
		return DecisionBlocked, "out of scope host"
	}
	return DecisionAllowed, "in scope URL"
}

type fakeReconRunner struct {
	order   []string
	outputs map[string]ReconStepOutput
	errs    map[string]error
	seenIPs map[string][]string
}

func (r *fakeReconRunner) RunStep(_ context.Context, tool string, targets []ScopedAsset, _ []int, _ contracts.ScopeRecord) (ReconStepOutput, error) {
	r.order = append(r.order, tool)
	if r.seenIPs == nil {
		r.seenIPs = make(map[string][]string)
	}
	vals := make([]string, len(targets))
	for i, a := range targets {
		vals[i] = a.Value
	}
	r.seenIPs[tool] = vals
	if err, ok := r.errs[tool]; ok {
		return ReconStepOutput{}, err
	}
	return r.outputs[tool], nil
}

func testReconScope() contracts.ScopeRecord {
	return contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-1",
		InScope: contracts.InScope{
			Hosts:          []string{"www.example.com"},
			Wildcards:      []string{"*.example.com"},
			Ports:          []int{80, 443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue",
		},
		OutOfScope: contracts.OutOfScope{
			DangerousURLs: []string{"/logout", "/delete"},
		},
		TiersAllowed:     []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		AllowIntelEgress: true,
	}
}

func TestReconOrchestratorScopeSSRFWildcardAndCNAME(t *testing.T) {
	gate := &fakeScopeGate{
		allowedHosts: map[string]bool{"www.example.com": true},
		wildcardBase: "example.com",
	}
	runner := &fakeReconRunner{
		outputs: map[string]ReconStepOutput{
			"subfinder": {
				Domains: []string{
					"staging.example.com", // wildcard -> queued_for_approval
					"evil.com",            // out of scope -> blocked
					"127.0.0.1",           // IP literal -> blocked
					"www.example.com;id",  // injection -> blocked
				},
			},
			"dnsx": {
				ResolvedIPs: map[string][]string{
					"www.example.com":       {"93.184.216.34", "104.21.48.1", "169.254.169.254", "10.0.0.1", "127.0.0.1"},
					"cname-bad.example.com": {"198.51.100.42"},
				},
				CNAMEs: map[string][]string{
					"cname-bad.example.com": {"thirdparty.other.com"},
				},
			},
			"cdncheck": {
				SharedCDNs: map[string]bool{"104.21.48.1": true},
			},
			"naabu": {
				OpenPorts: map[string][]int{"93.184.216.34": {80, 443}},
			},
			"tlsx": {
				CertSANs: []string{"admin.example.com", "bad.evil.com"},
			},
			"httpx": {
				URLs: []string{"https://www.example.com/", "https://www.example.com/logout", "https://evil.com/"},
			},
			"katana": {
				URLs: []string{"https://www.example.com/api", "https://www.example.com/delete?id=1", "file:///etc/passwd"},
			},
		},
	}

	orch := NewReconOrchestrator(gate, runner, ReconConfig{MaxAssets: 50})
	res, err := orch.Run(context.Background(), testReconScope())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	wantOrder := "subfinder,dnsx,cdncheck,naabu,tlsx,httpx,katana"
	if strings.Join(runner.order, ",") != wantOrder {
		t.Fatalf("step order = %v, want %s", runner.order, wantOrder)
	}

	// Ensure shared CDN IP was excluded from naabu.
	for _, ip := range runner.seenIPs["naabu"] {
		if ip == "104.21.48.1" {
			t.Fatal("shared CDN IP 104.21.48.1 must not be passed to naabu")
		}
		if ip == "169.254.169.254" || ip == "10.0.0.1" || ip == "127.0.0.1" {
			t.Fatalf("SSRF IP %s must not reach naabu", ip)
		}
	}

	// Check wildcard queued.
	queued := make(map[string]bool)
	for _, q := range res.QueuedForApproval {
		queued[q.Value] = true
	}
	if !queued["staging.example.com"] || !queued["admin.example.com"] {
		t.Fatalf("expected wildcard subdomains queued_for_approval, got %+v", res.QueuedForApproval)
	}

	// Check blocked includes SSRF, CNAME, dangerous URLs, evil.com, and file://.
	blocked := make(map[string]bool)
	for _, b := range res.Blocked {
		blocked[b.Value] = true
	}
	for _, mustBlock := range []string{
		"evil.com", "169.254.169.254", "10.0.0.1", "127.0.0.1",
		"thirdparty.other.com", "https://www.example.com/logout",
		"https://www.example.com/delete?id=1", "file:///etc/passwd",
	} {
		if !blocked[mustBlock] {
			t.Errorf("expected %q to be blocked in audit log", mustBlock)
		}
	}
}

func TestReconOrchestratorContinuesOnToolErrorButHaltsOnSandboxFatal(t *testing.T) {
	gate := &fakeScopeGate{allowedHosts: map[string]bool{"www.example.com": true}}
	runner := &fakeReconRunner{
		errs: map[string]error{"subfinder": errors.New("rate limited")},
	}
	orch := NewReconOrchestrator(gate, runner, ReconConfig{})
	res, err := orch.Run(context.Background(), testReconScope())
	if err != nil {
		t.Fatalf("expected tool error to continue, got %v", err)
	}
	if res.StepResults[0].Tool != "subfinder" || res.StepResults[0].Status != "failed" {
		t.Fatalf("expected subfinder failed status, got %+v", res.StepResults[0])
	}

	fatalRunner := &fakeReconRunner{
		errs: map[string]error{"subfinder": fmt.Errorf("verify clean: %w", ErrSandboxFatal)},
	}
	orch2 := NewReconOrchestrator(gate, fatalRunner, ReconConfig{})
	if _, err := orch2.Run(context.Background(), testReconScope()); !errors.Is(err, ErrSandboxFatal) {
		t.Fatalf("expected ErrSandboxFatal to halt chain, got %v", err)
	}
}

func TestReconOrchestratorPivotCap(t *testing.T) {
	gate := &fakeScopeGate{allowedHosts: map[string]bool{}}
	domains := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		d := fmt.Sprintf("sub%d.example.com", i)
		gate.allowedHosts[d] = true
		domains = append(domains, d)
	}
	runner := &fakeReconRunner{
		outputs: map[string]ReconStepOutput{"subfinder": {Domains: domains}},
	}
	scope := testReconScope()
	scope.InScope.Hosts = []string{"sub0.example.com"}
	orch := NewReconOrchestrator(gate, runner, ReconConfig{MaxAssets: 3})
	res, err := orch.Run(context.Background(), scope)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res.Allowed) != 3 {
		t.Fatalf("expected pivot cap to limit Allowed to 3, got %d", len(res.Allowed))
	}
}

func TestReconOrchestratorVAPTRegressions(t *testing.T) {
	gate := &fakeScopeGate{
		allowedHosts: map[string]bool{"www.example.com": true, "cname-bad.example.com": true},
	}
	runner := &fakeReconRunner{
		outputs: map[string]ReconStepOutput{
			"dnsx": {
				ResolvedIPs: map[string][]string{
					"www.example.com":       {"93.184.216.34", "104.21.48.1", "::ffff:169.254.169.254"},
					"cname-bad.example.com": {"198.51.100.42"},
				},
				CNAMEs: map[string][]string{
					"cname-bad.example.com": {"evil.thirdparty.net"},
				},
			},
			"cdncheck": {
				SharedCDNs: map[string]bool{"104.21.48.1": true},
			},
			"httpx": {
				URLs: []string{
					"http://[::ffff:169.254.169.254]/latest/meta-data/",
					"https://www.example.com/action?cmd=%64%65%6c%65%74%65",
					"https://www.example.com/api/%256c%256fgout",
					"http://0x7f.0.0.1/",
				},
			},
		},
	}
	scope := testReconScope()
	scope.InScope.Hosts = []string{"www.example.com", "cname-bad.example.com"}
	scope.InScope.IPVersions = []int{4, 6} // even with IPv6 allowed, mapped metadata IP must be blocked

	orch := NewReconOrchestrator(gate, runner, ReconConfig{})
	res, err := orch.Run(context.Background(), scope)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// SharedCDN audit list must actually be populated (MEDIUM-04).
	if len(res.SharedCDN) != 1 || res.SharedCDN[0].Value != "104.21.48.1" {
		t.Fatalf("expected 104.21.48.1 in SharedCDN, got %+v", res.SharedCDN)
	}

	// Out-of-scope CNAME host IP must not reach naabu (MEDIUM-01).
	for _, ip := range runner.seenIPs["naabu"] {
		if ip == "198.51.100.42" || strings.Contains(ip, "169.254") {
			t.Fatalf("blocked IP %s leaked to naabu", ip)
		}
	}

	blocked := make(map[string]bool)
	for _, b := range res.Blocked {
		blocked[b.Value] = true
	}
	for _, want := range []string{
		"::ffff:169.254.169.254",
		"198.51.100.42",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"https://www.example.com/action?cmd=%64%65%6c%65%74%65",
		"https://www.example.com/api/%256c%256fgout",
		"http://0x7f.0.0.1/",
	} {
		if !blocked[want] {
			t.Errorf("expected %q to be blocked", want)
		}
	}

	// cdncheck failure must fail closed (HIGH-03): naabu and tlsx must get 0 targets.
	failRunner := &fakeReconRunner{
		outputs: map[string]ReconStepOutput{
			"dnsx": {ResolvedIPs: map[string][]string{"www.example.com": {"93.184.216.34"}}},
		},
		errs: map[string]error{"cdncheck": errors.New("cdn db missing")},
	}
	orch2 := NewReconOrchestrator(gate, failRunner, ReconConfig{})
	if _, err := orch2.Run(context.Background(), testReconScope()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(failRunner.seenIPs["naabu"]) != 0 || len(failRunner.seenIPs["tlsx"]) != 0 {
		t.Fatalf("cdncheck failure must fail closed; naabu=%v tlsx=%v", failRunner.seenIPs["naabu"], failRunner.seenIPs["tlsx"])
	}
}

func TestReconAuditHashChainAndIntelOptIn(t *testing.T) {
	gate := &fakeScopeGate{allowedHosts: map[string]bool{"www.example.com": true}}
	runner := &fakeReconRunner{
		outputs: map[string]ReconStepOutput{
			"subfinder": {Domains: []string{"api.example.com"}},
		},
	}
	// Default off: AllowIntelEgress=false must skip subfinder.
	scope := testReconScope()
	scope.AllowIntelEgress = false
	orch := NewReconOrchestrator(gate, runner, ReconConfig{RunID: "run-42"})
	res, err := orch.Run(context.Background(), scope)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.RunID != "run-42" {
		t.Fatalf("RunID = %q, want run-42", res.RunID)
	}
	for _, tool := range runner.order {
		if tool == "subfinder" {
			t.Fatal("subfinder must be skipped when allow_intel_egress is false")
		}
	}
	if err := VerifyAuditChain(res.AuditLog); err != nil {
		t.Fatalf("VerifyAuditChain failed on clean log: %v", err)
	}
	if len(res.AuditLog) == 0 {
		t.Fatal("expected at least 1 audit entry")
	}
	tampered := append([]AuditEntry(nil), res.AuditLog...)
	tampered[0].Asset.Value = "evil.com"
	if err := VerifyAuditChain(tampered); err == nil {
		t.Fatal("VerifyAuditChain must detect tampered entry")
	}

	// Non-ASCII discovery must be logged as blocked with explicit punycode reason.
	scope.AllowIntelEgress = true
	runner2 := &fakeReconRunner{
		outputs: map[string]ReconStepOutput{
			"subfinder": {Domains: []string{"bücher.example.com"}},
		},
	}
	orch2 := NewReconOrchestrator(gate, runner2, ReconConfig{RunID: "run-43"})
	res2, err := orch2.Run(context.Background(), scope)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	foundNonASCII := false
	for _, b := range res2.Blocked {
		if b.Value == "bücher.example.com" && strings.Contains(b.Reason, "non-ASCII") {
			foundNonASCII = true
			break
		}
	}
	if !foundNonASCII {
		t.Fatalf("expected non-ASCII domain logged as blocked with reason, got %+v", res2.Blocked)
	}
}

func TestReconOrchestrator_OutOfScopeCIDRsBlocked(t *testing.T) {
	scope := testReconScope()
	scope.Version = "1.1.0"
	scope.InScope.CIDRs = []string{"93.184.216.0/24"}
	scope.OutOfScope.CIDRs = []string{"93.184.216.128/25"}

	gate := &fakeScopeGate{allowedHosts: map[string]bool{"www.example.com": true}}
	runner := &fakeReconRunner{
		outputs: map[string]ReconStepOutput{
			"dnsx": {
				ResolvedIPs: map[string][]string{"www.example.com": {"93.184.216.10", "93.184.216.130"}},
			},
			"cdncheck": {SharedCDNs: map[string]bool{}},
			"naabu":    {OpenPorts: map[string][]int{"93.184.216.10": {443}}},
			"tlsx":     {TLSPorts: map[string][]int{"93.184.216.10": {443}}},
		},
	}
	orch := NewReconOrchestrator(gate, runner, ReconConfig{RunID: "run-cidr-block"})
	res, err := orch.Run(context.Background(), scope)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	var allowed10, blocked130 bool
	for _, a := range res.Allowed {
		if a.Value == "93.184.216.10" {
			allowed10 = true
		}
	}
	for _, b := range res.Blocked {
		if b.Value == "93.184.216.130" && strings.Contains(b.Reason, "out_of_scope.cidrs") {
			blocked130 = true
		}
	}
	if !allowed10 || !blocked130 {
		t.Fatalf("expected .10 allowed and .130 blocked by out_of_scope.cidrs, got allowed=%v blocked=%v", res.Allowed, res.Blocked)
	}

	var dummy []ScopedAsset
	seen := make(map[string]struct{})
	orch.checkAndRecordDomain(context.Background(), &res, seen, scope, "93.184.216.131", "scope", &dummy)
	if len(dummy) != 0 {
		t.Fatalf("expected excluded literal IP not added to allowedDomains, got %+v", dummy)
	}
	var blocked131 bool
	for _, b := range res.Blocked {
		if b.Value == "93.184.216.131" && strings.Contains(b.Reason, "out_of_scope.cidrs") {
			blocked131 = true
		}
	}
	if !blocked131 {
		t.Fatalf("expected literal IP 93.184.216.131 in res.Blocked, got %+v", res.Blocked)
	}
}
