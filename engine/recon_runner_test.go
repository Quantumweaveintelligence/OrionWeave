package engine

import (
	"path/filepath"
	"strings"
	"testing"
)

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
