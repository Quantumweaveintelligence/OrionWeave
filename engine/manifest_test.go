package engine

import (
	"os"
	"path/filepath"
	"testing"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const validManifestYAML = `name: httpx
version: "1.6.10"
image: "projectdiscovery/httpx"
image_digest: "sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b"
command_template:
  - "-l"
  - "/work/targets.txt"
  - "-json"
input_type: urls
timeout_sec: 300
cpu_limit: "1.0"
mem_limit: "512m"
output_format: jsonl
tier: safe-active
engine_family: projectdiscovery-httpx
speaks_http: true
needs_tls_passthrough: false
licence: MIT
`

func writeManifest(t *testing.T, dir, tool, content string) {
	t.Helper()
	toolDir := filepath.Join(dir, tool)
	if err := os.MkdirAll(toolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolDir, "manifest.yaml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadValidManifest(t *testing.T) {
	dir := t.TempDir()
	writeManifest(t, dir, "httpx", validManifestYAML)

	loader := NewManifestLoader(dir)
	m, err := loader.Load("httpx")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.Name != "httpx" {
		t.Errorf("name = %q, want httpx", m.Name)
	}
	if m.Tier != contracts.TierSafeActive {
		t.Errorf("tier = %q, want safe-active", m.Tier)
	}
	if !m.SpeaksHTTP {
		t.Error("speaks_http should be true")
	}
}

func TestLoadMissingManifest(t *testing.T) {
	loader := NewManifestLoader(t.TempDir())
	_, err := loader.Load("nonexistent")
	if err == nil {
		t.Fatal("expected error for missing manifest")
	}
}

func TestLoadInvalidToolName(t *testing.T) {
	for _, name := range []string{"", "UPPER", "../etc", "a b", "a/b", "123starts-with-digit"} {
		loader := NewManifestLoader(t.TempDir())
		_, err := loader.Load(name)
		if err == nil {
			t.Errorf("expected error for tool name %q", name)
		}
	}
}

func TestLoadPlaceholderDigest(t *testing.T) {
	yaml := `name: bad
version: "1.0"
image: "example/bad"
image_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
command_template: ["run"]
input_type: urls
timeout_sec: 60
cpu_limit: "1.0"
mem_limit: "256m"
output_format: json
tier: passive
engine_family: test
speaks_http: false
needs_tls_passthrough: false
`
	dir := t.TempDir()
	writeManifest(t, dir, "bad", yaml)

	loader := NewManifestLoader(dir)
	_, err := loader.Load("bad")
	if err == nil {
		t.Fatal("expected error for placeholder digest")
	}
}

func TestLoadMissingDigest(t *testing.T) {
	yaml := `name: nodigest
version: "1.0"
image: "example/nodigest"
image_digest: ""
command_template: ["run"]
input_type: urls
timeout_sec: 60
cpu_limit: "1.0"
mem_limit: "256m"
output_format: json
tier: passive
engine_family: test
speaks_http: false
needs_tls_passthrough: false
`
	dir := t.TempDir()
	writeManifest(t, dir, "nodigest", yaml)

	loader := NewManifestLoader(dir)
	_, err := loader.Load("nodigest")
	if err == nil {
		t.Fatal("expected error for empty digest")
	}
}

func TestLoadInvalidTier(t *testing.T) {
	yaml := `name: badtier
version: "1.0"
image: "example/badtier"
image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
command_template: ["run"]
input_type: urls
timeout_sec: 60
cpu_limit: "1.0"
mem_limit: "256m"
output_format: json
tier: destructive
engine_family: test
speaks_http: false
needs_tls_passthrough: false
`
	dir := t.TempDir()
	writeManifest(t, dir, "badtier", yaml)

	loader := NewManifestLoader(dir)
	_, err := loader.Load("badtier")
	if err == nil {
		t.Fatal("expected error for invalid tier")
	}
}

func TestImageRef(t *testing.T) {
	m := contracts.ToolManifest{
		Image:       "projectdiscovery/httpx:v1.6.10",
		ImageDigest: "sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b",
	}
	got := ImageRef(m)
	want := "projectdiscovery/httpx@sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b"
	if got != want {
		t.Errorf("ImageRef = %q, want %q", got, want)
	}
}

func TestImageRefNoTag(t *testing.T) {
	m := contracts.ToolManifest{
		Image:       "example/tool",
		ImageDigest: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	got := ImageRef(m)
	want := "example/tool@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if got != want {
		t.Errorf("ImageRef = %q, want %q", got, want)
	}
}
