// Package contracts defines the shared Phase 1 data contracts for OrionWeave.
package contracts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
)

var validDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type Tier string

const (
	TierPassive    Tier = "passive"
	TierSafeActive Tier = "safe-active"
	TierIntrusive  Tier = "intrusive"
)

type ScopeWindow struct {
	TZ    string `json:"tz"`
	Start string `json:"start"`
	End   string `json:"end"`
}

type ScopeLimits struct {
	MaxRPS        float64     `json:"max_rps"`
	MaxQueueDepth int         `json:"max_queue_depth"`
	MaxWaitMS     int         `json:"max_wait_ms"`
	Window        ScopeWindow `json:"window"`
	HardStop      bool        `json:"hard_stop"`
}

// ProxyTrafficStats records which proxy route a tool job used. These counters
// are snapshotted per job by the controller and included in its result.
type ProxyTrafficStats struct {
	InterceptedConnections uint64 `json:"intercepted_connections"`
	PassthroughConnections uint64 `json:"passthrough_connections"`
	PassthroughRejections  uint64 `json:"passthrough_rejections"`
	ConnectAttempts        uint64 `json:"connect_attempts"`
	TLSHandshakeFailures   uint64 `json:"tls_handshake_failures"`
}

// Difference returns a saturating counter delta from an earlier snapshot.
func (s ProxyTrafficStats) Difference(before ProxyTrafficStats) ProxyTrafficStats {
	delta := func(after, prior uint64) uint64 {
		if after < prior {
			return 0
		}
		return after - prior
	}
	return ProxyTrafficStats{
		InterceptedConnections: delta(s.InterceptedConnections, before.InterceptedConnections),
		PassthroughConnections: delta(s.PassthroughConnections, before.PassthroughConnections),
		PassthroughRejections:  delta(s.PassthroughRejections, before.PassthroughRejections),
		ConnectAttempts:        delta(s.ConnectAttempts, before.ConnectAttempts),
		TLSHandshakeFailures:   delta(s.TLSHandshakeFailures, before.TLSHandshakeFailures),
	}
}

type InScope struct {
	Hosts            []string `json:"hosts"`
	Wildcards        []string `json:"wildcards,omitempty"`
	CIDRs            []string `json:"cidrs,omitempty"`
	Ports            []int    `json:"ports"`
	IPVersions       []int    `json:"ip_versions"`
	WildcardPolicy   string   `json:"wildcard_policy"`
	LoginEndpoint    string   `json:"login_endpoint,omitempty"`
	GraphQLEndpoints []string `json:"graphql_endpoints,omitempty"`
}

type OutOfScope struct {
	Hosts                []string `json:"hosts"`
	Paths                []string `json:"paths"`
	DangerousURLs        []string `json:"dangerous_urls"`
	MethodsBlocked       []string `json:"methods_blocked"`
	APIEndpointsExcluded []string `json:"api_endpoints_excluded,omitempty"`
}

type ScopeRecord struct {
	Version          string      `json:"version"`
	EngagementID     string      `json:"engagement_id"`
	ConsentSHA256    string      `json:"consent_sha256,omitempty"`
	InScope          InScope     `json:"in_scope"`
	OutOfScope       OutOfScope  `json:"out_of_scope"`
	TiersAllowed     []Tier      `json:"tiers_allowed"`
	Limits           ScopeLimits `json:"limits"`
	WAF              string      `json:"waf,omitempty"`
	AllowIntelEgress bool        `json:"allow_intel_egress,omitempty"`
}

// SHA256 returns the hex-encoded SHA-256 digest of the canonical JSON encoding of the ScopeRecord.
func (s ScopeRecord) SHA256() (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("marshal scope record: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

type ToolManifest struct {
	Name                string   `json:"name" yaml:"name"`
	Version             string   `json:"version" yaml:"version"`
	Image               string   `json:"image" yaml:"image"`
	ImageDigest         string   `json:"image_digest" yaml:"image_digest"`
	ImageID             string   `json:"image_id,omitempty" yaml:"image_id,omitempty"`
	CommandTemplate     []string `json:"command_template" yaml:"command_template"`
	AllowedFlags        []string `json:"allowed_flags" yaml:"allowed_flags"`
	ValueFlags          []string `json:"value_flags,omitempty" yaml:"value_flags,omitempty"`
	InputType           string   `json:"input_type" yaml:"input_type"`
	TimeoutSec          int      `json:"timeout_sec" yaml:"timeout_sec"`
	CPULimit            string   `json:"cpu_limit" yaml:"cpu_limit"`
	MemLimit            string   `json:"mem_limit" yaml:"mem_limit"`
	OutputFormat        string   `json:"output_format" yaml:"output_format"`
	Tier                Tier     `json:"tier" yaml:"tier"`
	EngineFamily        string   `json:"engine_family" yaml:"engine_family"`
	SpeaksHTTP          bool     `json:"speaks_http" yaml:"speaks_http"`
	NeedsTLSPassthrough bool     `json:"needs_tls_passthrough" yaml:"needs_tls_passthrough"`
	RequiresHTTP2       bool     `json:"requires_http2,omitempty" yaml:"requires_http2,omitempty"`
	NetworkProfile      string   `json:"network_profile,omitempty" yaml:"network_profile,omitempty"`
	IntelHosts          []string `json:"intel_hosts,omitempty" yaml:"intel_hosts,omitempty"`
	UnsupportedReason   string   `json:"unsupported_reason,omitempty" yaml:"unsupported_reason,omitempty"`
	Licence             string   `json:"licence,omitempty" yaml:"licence,omitempty"`
}

// ValidateDigest rejects missing, malformed, or all-zero sha256 digests.
func (m ToolManifest) ValidateDigest() error {
	const zeroDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if !validDigestPattern.MatchString(m.ImageDigest) || m.ImageDigest == zeroDigest {
		return fmt.Errorf("tool %q has unpinned, malformed, or placeholder image_digest %q", m.Name, m.ImageDigest)
	}
	return nil
}

type ScanJob struct {
	Version         string              `json:"version"`
	JobID           string              `json:"job_id"`
	EngagementID    string              `json:"engagement_id"`
	Tool            string              `json:"tool"`
	Tier            Tier                `json:"tier"`
	ScopeSHA256     string              `json:"scope_sha256"`
	PinnedDNS       map[string][]string `json:"pinned_dns"`
	Targets         []string            `json:"targets"`
	MaxObservations int                 `json:"max_observations,omitempty"`
}

type JobStatus struct {
	Version           string `json:"version"`
	JobID             string `json:"job_id"`
	State             string `json:"state"`
	UpdatedAt         string `json:"updated_at"`
	Checkpoint        string `json:"checkpoint,omitempty"`
	ErrorReason       string `json:"error_reason,omitempty"`
	ObservationsCount int    `json:"observations_count,omitempty"`
}

type Observation struct {
	Version        string         `json:"version"`
	Tool           string         `json:"tool"`
	EngineFamily   string         `json:"engine_family"`
	Tier           Tier           `json:"tier"`
	Category       string         `json:"category"`
	Target         string         `json:"target"`
	Title          string         `json:"title"`
	Severity       string         `json:"severity"`
	CheckID        string         `json:"check_id"`
	Request        string         `json:"request,omitempty"`
	Response       string         `json:"response,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	EvidenceRef    string         `json:"evidence_ref"`
	EvidenceSHA256 string         `json:"evidence_sha256"`
}

type CorrelatedFinding struct {
	Version             string   `json:"version"`
	FindingID           string   `json:"finding_id"`
	Fingerprint         string   `json:"fingerprint"`
	Sources             []string `json:"sources"`
	CorroborationCount  int      `json:"corroboration_count"`
	VerificationStatus  string   `json:"verification_status"`
	ReviewStatus        string   `json:"review_status"`
	Confidence          float64  `json:"confidence"`
	Severity            string   `json:"severity"`
	CheckID             string   `json:"check_id"`
	CWE                 []string `json:"cwe"`
	OWASP               []string `json:"owasp"`
	RawEvidenceRef         string   `json:"raw_evidence_ref"`
	RedactedEvidenceRef    string   `json:"redacted_evidence_ref"`
	RawEvidenceSHA256      string   `json:"raw_evidence_sha256,omitempty"`
	RedactedEvidenceSHA256 string   `json:"redacted_evidence_sha256,omitempty"`
}
