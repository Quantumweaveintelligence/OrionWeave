package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

type spySpecRunner struct {
	captureData []byte
	lastSpec    ContainerSpec
}

func (s *spySpecRunner) Create(_ context.Context, spec ContainerSpec) (string, error) {
	s.lastSpec = spec
	return "ctr-spy", nil
}
func (s *spySpecRunner) Start(_ context.Context, _ string) error { return nil }
func (s *spySpecRunner) Wait(_ context.Context, _ string) (ContainerResult, error) {
	return ContainerResult{ExitCode: 0}, nil
}
func (s *spySpecRunner) CaptureStdout(_ context.Context, _ string, _ int64) ([]byte, error) {
	return s.captureData, nil
}
func (s *spySpecRunner) Remove(_ context.Context, _ string) error { return nil }

func TestControllerReconStepRunnerUsesSandboxAndStdin(t *testing.T) {
	sb := &mockSandbox{}
	runner := &spySpecRunner{
		captureData: []byte(`{"host":"lab.example.com","a":["93.184.216.34"]}` + "\n"),
	}
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	ctrl := NewJobController(sb, runner, loader, 8080)
	ctrl.nowFn = func() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) }
	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}

	stepRunner := NewControllerReconStepRunner(ctrl, loader, "t", map[string][]string{
		"lab.example.com": {"93.184.216.34"},
	})
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-ctrl",
		InScope: contracts.InScope{
			Hosts:          []string{"lab.example.com"},
			Ports:          []int{80, 443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue",
		},
		OutOfScope: contracts.OutOfScope{
			DangerousURLs: []string{"/logout"},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 10,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: "2026-12-14T11:00:00Z",
				End:   "2026-12-14T14:00:00Z",
			},
			HardStop: true,
		},
	}

	out, err := stepRunner.RunStep(context.Background(), "dnsx", []ScopedAsset{
		{Value: "lab.example.com", Kind: AssetDomain, Decision: DecisionAllowed},
	}, []int{80, 443}, scope)
	if err != nil {
		t.Fatalf("RunStep(dnsx): %v", err)
	}
	if len(out.ResolvedIPs["lab.example.com"]) != 1 || out.ResolvedIPs["lab.example.com"][0] != "93.184.216.34" {
		t.Fatalf("unexpected resolved IPs: %+v", out.ResolvedIPs)
	}
	if runner.lastSpec.Stdin != "lab.example.com\n" {
		t.Fatalf("expected ContainerSpec.Stdin = %q, got %q", "lab.example.com\n", runner.lastSpec.Stdin)
	}
	if !strings.HasPrefix(runner.lastSpec.NetworkMode, "container:") {
		t.Fatalf("expected sandboxed NetworkMode container:<pauseID>, got %q", runner.lastSpec.NetworkMode)
	}
	if runner.lastSpec.Runtime != "runsc" || !runner.lastSpec.ReadOnly {
		t.Fatalf("expected hardened runsc/read-only spec, got %+v", runner.lastSpec)
	}
	if !sb.createCalled || sb.teardownCalled.Load() == 0 || sb.verifyCalled.Load() == 0 {
		t.Fatalf("expected CreateNetns, Teardown, VerifyClean called: create=%v teardown=%d verify=%d",
			sb.createCalled, sb.teardownCalled.Load(), sb.verifyCalled.Load())
	}
}

func TestBuildStepCommandDNSxUsesStdin(t *testing.T) {
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	m, err := loader.Load("dnsx")
	if err != nil {
		t.Fatalf("load dnsx manifest: %v", err)
	}
	targets := []ScopedAsset{
		{Value: "www.example.com", Kind: AssetDomain, Decision: DecisionAllowed},
		{Value: "api.example.com", Kind: AssetDomain, Decision: DecisionAllowed},
	}
	argv, stdin, err := buildStepCommand(m, targets, nil, 5)
	if err != nil {
		t.Fatalf("buildStepCommand(dnsx): %v", err)
	}
	if strings.Contains(strings.Join(argv, " "), "-d") {
		t.Fatalf("dnsx argv must not contain -d (brute-force flag): %v", argv)
	}
	if strings.Contains(strings.Join(argv, " "), "www.example.com") {
		t.Fatalf("dnsx targets must go on stdin, not argv: %v", argv)
	}
	wantStdin := "www.example.com\napi.example.com\n"
	if stdin != wantStdin {
		t.Fatalf("dnsx stdin = %q, want %q", stdin, wantStdin)
	}
}

func TestBuildStepCommandHTTPxUsesFlagAndNoStdin(t *testing.T) {
	loader := NewManifestLoader(filepath.Join("..", "tools"))
	m, err := loader.Load("httpx")
	if err != nil {
		t.Fatalf("load httpx manifest: %v", err)
	}
	targets := []ScopedAsset{
		{Value: "https://www.example.com/", Kind: AssetURL, Decision: DecisionAllowed},
	}
	argv, stdin, err := buildStepCommand(m, targets, []int{443}, 5)
	if err != nil {
		t.Fatalf("buildStepCommand(httpx): %v", err)
	}
	if stdin != "" {
		t.Fatalf("httpx should not use stdin, got %q", stdin)
	}
	if !strings.Contains(strings.Join(argv, " "), "-u https://www.example.com/") {
		t.Fatalf("httpx argv missing -u target: %v", argv)
	}
}

func TestParseReconStepOutputAllTools(t *testing.T) {
	cases := []struct {
		tool  string
		input string
		check func(t *testing.T, out ReconStepOutput)
	}{
		{
			tool:  "subfinder",
			input: `{"host":"api.example.com"}` + "\n",
			check: func(t *testing.T, out ReconStepOutput) {
				if len(out.Domains) != 1 || out.Domains[0] != "api.example.com" {
					t.Fatalf("unexpected domains: %+v", out.Domains)
				}
			},
		},
		{
			tool:  "dnsx",
			input: `{"host":"www.example.com","a":["93.184.216.34"],"cname":["cdn.other.com"]}` + "\n",
			check: func(t *testing.T, out ReconStepOutput) {
				if len(out.ResolvedIPs["www.example.com"]) != 1 || len(out.CNAMEs["www.example.com"]) != 1 {
					t.Fatalf("unexpected dnsx output: %+v", out)
				}
			},
		},
		{
			tool:  "cdncheck",
			input: `{"input":"104.21.48.1","cdn":true}` + "\n",
			check: func(t *testing.T, out ReconStepOutput) {
				if !out.SharedCDNs["104.21.48.1"] {
					t.Fatalf("expected shared CDN true: %+v", out.SharedCDNs)
				}
			},
		},
		{
			tool:  "tlsx",
			input: `{"subject_cn":"lab.example.com","subject_an":["evil.example.org"]}` + "\n",
			check: func(t *testing.T, out ReconStepOutput) {
				if len(out.CertSANs) != 2 {
					t.Fatalf("unexpected SANs: %+v", out.CertSANs)
				}
			},
		},
		{
			tool:  "httpx",
			input: `{"url":"http://127.0.0.1:8080/"}` + "\n",
			check: func(t *testing.T, out ReconStepOutput) {
				if len(out.URLs) != 1 {
					t.Fatalf("unexpected httpx URLs: %+v", out.URLs)
				}
			},
		},
		{
			tool:  "katana",
			input: `{"request":{"endpoint":"http://127.0.0.1:8080/api/ping"}}` + "\n",
			check: func(t *testing.T, out ReconStepOutput) {
				if len(out.URLs) != 1 || out.URLs[0] != "http://127.0.0.1:8080/api/ping" {
					t.Fatalf("unexpected katana URLs: %+v", out.URLs)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			out, err := parseReconStepOutput(tc.tool, strings.NewReader(tc.input))
			if err != nil {
				t.Fatalf("parseReconStepOutput(%s): %v", tc.tool, err)
			}
			tc.check(t, out)
		})
	}
}
