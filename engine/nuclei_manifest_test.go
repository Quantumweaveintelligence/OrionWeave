package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

func TestNucleiManifestPolicyAndArgv(t *testing.T) {
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("nuclei")
	if err != nil {
		t.Fatalf("load nuclei manifest: %v", err)
	}
	if !m.SpeaksHTTP || m.NeedsTLSPassthrough || m.RequiresHTTP2 {
		t.Fatalf("nuclei manifest must enforce HTTP/1.1 interception: speaks_http=%v passthrough=%v http2=%v",
			m.SpeaksHTTP, m.NeedsTLSPassthrough, m.RequiresHTTP2)
	}
	if m.ImageID == "" {
		t.Fatal("nuclei manifest must pin provisional local image_id")
	}
	if m.EffectiveToolVersion() != m.Version+"+templates-"+m.TemplateRelease {
		t.Fatalf("unexpected EffectiveToolVersion: %q", m.EffectiveToolVersion())
	}
	if err := validateHTTPToolProxyRequirements(m, true, true); err != nil {
		t.Fatalf("validateHTTPToolProxyRequirements: %v", err)
	}

	argv, err := BuildURLArgv(m, []string{"https://example.com"}, []uint16{443}, 5)
	if err != nil {
		t.Fatalf("BuildURLArgv: %v", err)
	}
	if err := validateNucleiArgv(argv); err != nil {
		t.Fatalf("validateNucleiArgv(%v): %v", argv, err)
	}

	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"-type=http",
		"-exclude-type=code,dns,file,headless,javascript,ssl,tcp,websocket,whois,workflow",
		"-tags=cve,misconfig,exposure,tech",
		"-exclude-tags=dos,fuzz,intrusive",
		"-severity=info,low,medium,high,critical",
		"-retries=0",
		"-ni",
		"-duc",
		"-omit-raw",
		"-omit-template",
		"-jsonl",
		"-silent",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("nuclei argv missing %q: %v", want, argv)
		}
	}
	if strings.Contains(joined, "-t=") || strings.Contains(joined, "-type=http,ssl") {
		t.Fatalf("nuclei argv contains forbidden flag: %v", argv)
	}
}

func TestVerifyManifestImage(t *testing.T) {
	expected := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	m := contracts.ToolManifest{
		Name:        "nuclei",
		Version:     "3.11.1",
		Image:       "orionweave/nuclei",
		ImageDigest: expected,
		ImageID:     expected,
	}

	t.Run("exact_match_returns_verified_id", func(t *testing.T) {
		var gotRef string
		got, err := verifyManifestImage(context.Background(), m, func(_ context.Context, ref string) (string, error) {
			gotRef = ref
			return expected + "\n", nil
		})
		if err != nil {
			t.Fatalf("verifyManifestImage unexpected error: %v", err)
		}
		if gotRef != "orionweave/nuclei:3.11.1" {
			t.Fatalf("inspected ref = %q, want orionweave/nuclei:3.11.1", gotRef)
		}
		if got != expected {
			t.Fatalf("verified image = %q, want %q", got, expected)
		}
	})

	t.Run("tag_moved_mismatch_fails_closed", func(t *testing.T) {
		_, err := verifyManifestImage(context.Background(), m, func(_ context.Context, _ string) (string, error) {
			return other, nil
		})
		if err == nil || !strings.Contains(err.Error(), "ID mismatch") {
			t.Fatalf("expected ID mismatch error, got %v", err)
		}
	})

	t.Run("missing_image_fails_closed", func(t *testing.T) {
		_, err := verifyManifestImage(context.Background(), m, func(_ context.Context, _ string) (string, error) {
			return "", errors.New("No such image")
		})
		if err == nil || !strings.Contains(err.Error(), "No such image") {
			t.Fatalf("expected missing image error, got %v", err)
		}
	})

	t.Run("invalid_manifest_image_id_fails_closed", func(t *testing.T) {
		bad := m
		bad.ImageID = "not-a-digest"
		if _, err := verifyManifestImage(context.Background(), bad, nil); err == nil {
			t.Fatal("expected error for invalid manifest image_id")
		}
	})
}

func TestNucleiManifestTemplateCommitMatchesDockerfile(t *testing.T) {
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("nuclei")
	if err != nil {
		t.Fatalf("load nuclei manifest: %v", err)
	}
	dfBytes, err := os.ReadFile(filepath.Clean("../tools/nuclei/Dockerfile"))
	if err != nil {
		t.Fatalf("read nuclei Dockerfile: %v", err)
	}
	re := regexp.MustCompile(`(?m)^ARG\s+TEMPLATES_COMMIT=([a-f0-9]{40})\s*$`)
	matches := re.FindSubmatch(dfBytes)
	if len(matches) != 2 {
		t.Fatalf("TEMPLATES_COMMIT not found in tools/nuclei/Dockerfile")
	}
	if string(matches[1]) != m.TemplateCommit {
		t.Fatalf("nuclei manifest template_commit %q != Dockerfile TEMPLATES_COMMIT %q", m.TemplateCommit, string(matches[1]))
	}
}
