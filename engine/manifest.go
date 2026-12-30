package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"go.yaml.in/yaml/v3"
)

var (
	validManifestName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	reImageField      = regexp.MustCompile(`^[a-z0-9][a-z0-9./_:-]*$`)
	reTemplateCommit  = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

// ManifestLoader reads and validates tool manifests from a directory tree.
type ManifestLoader struct {
	baseDir string
}

func NewManifestLoader(baseDir string) *ManifestLoader {
	return &ManifestLoader{baseDir: baseDir}
}

// Load reads tools/<name>/manifest.yaml, validates it, and returns the manifest.
func (l *ManifestLoader) Load(toolName string) (contracts.ToolManifest, error) {
	if !validManifestName.MatchString(toolName) {
		return contracts.ToolManifest{}, fmt.Errorf("invalid tool name %q", toolName)
	}

	path := filepath.Join(l.baseDir, toolName, "manifest.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		return contracts.ToolManifest{}, fmt.Errorf("read manifest %s: %w", path, err)
	}

	var m contracts.ToolManifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return contracts.ToolManifest{}, fmt.Errorf("parse manifest %s: %w", path, err)
	}

	if err := validateManifest(m); err != nil {
		return contracts.ToolManifest{}, fmt.Errorf("validate manifest %s: %w", path, err)
	}

	return m, nil
}

// ImageRef returns the image reference in image@sha256:... form for Docker create.
func ImageRef(m contracts.ToolManifest) string {
	return imageRepository(m.Image) + "@" + m.ImageDigest
}

// imageRepository removes a tag while preserving a registry port.
func imageRepository(image string) string {
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon > lastSlash {
		return image[:lastColon]
	}
	return image
}

func validateManifest(m contracts.ToolManifest) error {
	if m.Name == "" {
		return fmt.Errorf("name is required")
	}
	if m.Version == "" {
		return fmt.Errorf("version is required")
	}
	if m.Image == "" {
		return fmt.Errorf("image is required")
	}
	if !reImageField.MatchString(m.Image) {
		return fmt.Errorf("image %q contains invalid characters (allowed: [a-z0-9./_:-], no digest)", m.Image)
	}
	repo := imageRepository(m.Image)
	if strings.Contains(repo, "..") || strings.Contains(repo, "//") {
		return fmt.Errorf("image %q contains path traversal or empty segment", m.Image)
	}
	if err := m.ValidateDigest(); err != nil {
		return err
	}
	if len(m.CommandTemplate) == 0 {
		return fmt.Errorf("command_template is required")
	}
	if len(m.AllowedFlags) == 0 {
		return fmt.Errorf("allowed_flags is required")
	}
	if err := checkAllowedFlags(m.CommandTemplate, m.AllowedFlags, m.ValueFlags...); err != nil {
		return err
	}
	if isZAPManifest(m) {
		if err := validateZAPCommandTemplate(m.CommandTemplate); err != nil {
			return err
		}
	}
	if m.TimeoutSec < 1 {
		return fmt.Errorf("timeout_sec must be >= 1")
	}
	if m.CPULimit == "" {
		return fmt.Errorf("cpu_limit is required")
	}
	if m.MemLimit == "" {
		return fmt.Errorf("mem_limit is required")
	}
	switch m.Tier {
	case contracts.TierPassive, contracts.TierSafeActive, contracts.TierIntrusive:
	default:
		return fmt.Errorf("invalid tier %q", m.Tier)
	}
	if m.EngineFamily == "" {
		return fmt.Errorf("engine_family is required")
	}
	if strings.EqualFold(m.Name, "nuclei") {
		if strings.TrimSpace(m.TemplateRelease) == "" {
			return fmt.Errorf("nuclei manifest requires template_release")
		}
		if !reTemplateCommit.MatchString(m.TemplateCommit) {
			return fmt.Errorf("nuclei manifest requires 40-char hex template_commit, got %q", m.TemplateCommit)
		}
	}
	switch m.InputType {
	case "urls", "hosts", "domains", "cidr", "openapi", "none":
	default:
		return fmt.Errorf("invalid input_type %q", m.InputType)
	}
	switch m.NetworkProfile {
	case "", "target", "intel", "offline":
	default:
		return fmt.Errorf("invalid network_profile %q", m.NetworkProfile)
	}
	if m.NetworkProfile == "intel" && len(m.IntelHosts) == 0 {
		return fmt.Errorf("network_profile \"intel\" requires at least one intel_hosts entry")
	}
	for _, host := range m.IntelHosts {
		if _, err := ValidateDomain(host); err != nil {
			return fmt.Errorf("invalid intel_hosts entry %q: %w", host, err)
		}
	}
	switch m.OutputFormat {
	case "jsonl", "json", "xml", "text":
	default:
		return fmt.Errorf("invalid output_format %q", m.OutputFormat)
	}
	return nil
}
