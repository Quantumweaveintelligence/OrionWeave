package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const validManifestYAML = `name: httpx
version: "1.6.10"
image: "projectdiscovery/httpx"
image_digest: "sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b"
command_template:
  - "-json"
  - "{{targets}}"
allowed_flags: ["-json"]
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

func TestLoadMalformedDigestRejected(t *testing.T) {
	cases := []struct {
		name   string
		digest string
	}{
		{name: "short-digest", digest: "sha256:abc123"},
		{name: "non-hex", digest: "sha256:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"},
		{name: "missing-prefix", digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{name: "tag-instead-of-digest", digest: "latest"},
		{name: "leading-whitespace", digest: " sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{name: "trailing-whitespace", digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "},
		{name: "uppercase-hex", digest: "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yaml := "name: bad\nversion: \"1.0\"\nimage: \"example/bad\"\nimage_digest: \"" + tc.digest + "\"\ncommand_template: [\"run\"]\nallowed_flags: [\"-safe\"]\ninput_type: domains\ntimeout_sec: 60\ncpu_limit: \"1.0\"\nmem_limit: \"256m\"\noutput_format: jsonl\ntier: passive\nengine_family: test\nspeaks_http: false\nneeds_tls_passthrough: false\n"
			dir := t.TempDir()
			writeManifest(t, dir, "bad", yaml)
			loader := NewManifestLoader(dir)
			if _, err := loader.Load("bad"); err == nil {
				t.Errorf("expected error for malformed digest %q", tc.digest)
			}
		})
	}
}

func TestLoadImagePathChecksApplyToRepository(t *testing.T) {
	yaml := strings.Replace(validManifestYAML,
		`image: "projectdiscovery/httpx"`,
		`image: "registry.example/httpx:v1..2"`, 1)
	dir := t.TempDir()
	writeManifest(t, dir, "httpx", yaml)
	if _, err := NewManifestLoader(dir).Load("httpx"); err != nil {
		t.Fatalf("valid tag punctuation should not be treated as repository traversal: %v", err)
	}
}

func TestLoadImageFieldValidation(t *testing.T) {
	base := func(image string) string {
		return "name: bad\nversion: \"1.0\"\nimage: \"" + image + "\"\nimage_digest: \"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\ncommand_template: [\"run\"]\nallowed_flags: [\"-safe\"]\ninput_type: domains\ntimeout_sec: 60\ncpu_limit: \"1.0\"\nmem_limit: \"256m\"\noutput_format: jsonl\ntier: passive\nengine_family: test\nspeaks_http: false\nneeds_tls_passthrough: false\n"
	}
	cases := []struct {
		name  string
		image string
	}{
		{"double-digest", "evil.com/img@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"second-at", "img@@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"uppercase", "Evil.com/Tool"},
		{"uppercase-hex-in-image", "img:ABC123"},
		{"whitespace", "img name"},
		{"leading-space", " img"},
		{"at-sign-only", "img@latest"},
		{"path-traversal", "evil/../registry/img"},
		{"double-slash", "registry//img"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeManifest(t, dir, "bad", base(tc.image))
			loader := NewManifestLoader(dir)
			_, err := loader.Load("bad")
			if err == nil {
				t.Fatalf("expected error for image %q", tc.image)
			}
			msg := err.Error()
			if !strings.Contains(msg, "invalid characters") && !strings.Contains(msg, "path traversal") {
				t.Errorf("unexpected error for %q: %v", tc.image, err)
			}
		})
	}
}

func TestLoadDomainsAndIntelProfile(t *testing.T) {
	validIntel := `name: subfinder
version: "2.6.8"
image: "projectdiscovery/subfinder"
image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
command_template: ["-silent", "-json"]
allowed_flags: ["-silent", "-json"]
input_type: domains
timeout_sec: 120
cpu_limit: "0.5"
mem_limit: "256m"
output_format: jsonl
tier: passive
engine_family: projectdiscovery-subfinder
speaks_http: false
needs_tls_passthrough: false
network_profile: intel
intel_hosts:
  - "crt.sh"
`
	dir := t.TempDir()
	writeManifest(t, dir, "subfinder", validIntel)
	loader := NewManifestLoader(dir)
	m, err := loader.Load("subfinder")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.InputType != "domains" || m.NetworkProfile != "intel" || len(m.IntelHosts) != 1 {
		t.Fatalf("unexpected fields: input_type=%q network_profile=%q intel_hosts=%v", m.InputType, m.NetworkProfile, m.IntelHosts)
	}

	missingHosts := `name: subfinder
version: "2.6.8"
image: "projectdiscovery/subfinder"
image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
command_template: ["-silent", "-json"]
allowed_flags: ["-silent", "-json"]
input_type: domains
timeout_sec: 120
cpu_limit: "0.5"
mem_limit: "256m"
output_format: jsonl
tier: passive
engine_family: projectdiscovery-subfinder
speaks_http: false
needs_tls_passthrough: false
network_profile: intel
`
	writeManifest(t, dir, "badintel", missingHosts)
	if _, err := loader.Load("badintel"); err == nil {
		t.Fatal("expected error for intel network_profile without intel_hosts")
	}

	badProfile := `name: badprof
version: "1.0"
image: "example/tool"
image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
command_template: ["run"]
input_type: domains
timeout_sec: 60
cpu_limit: "0.5"
mem_limit: "256m"
output_format: jsonl
tier: passive
engine_family: test
speaks_http: false
needs_tls_passthrough: false
network_profile: unrestricted
`
	writeManifest(t, dir, "badprof", badProfile)
	if _, err := loader.Load("badprof"); err == nil {
		t.Fatal("expected error for invalid network_profile")
	}
}
