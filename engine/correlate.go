package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const correlatedFindingVersion = "1.1.0"

var knownToolEngineFamily = map[string]string{
	"testssl":   "testssl-sh",
	"sslyze":    "nablac0d3-sslyze",
	"zap":       "owasp-zap",
	"nuclei":    "projectdiscovery-nuclei",
	"httpx":     "projectdiscovery-httpx",
	"katana":    "projectdiscovery-katana",
	"naabu":     "projectdiscovery-naabu",
	"tlsx":      "projectdiscovery-tlsx",
	"dnsx":      "projectdiscovery-dnsx",
	"subfinder": "projectdiscovery-subfinder",
	"cdncheck":  "projectdiscovery-cdncheck",
}

// canonicalCheckEntry maps tool-specific check IDs to a shared canonical key
// and optional default CWE/OWASP tags when adapters do not supply them.
type canonicalCheckEntry struct {
	key   string
	cwe   []string
	owasp []string
}

var canonicalCheckMap = map[string]canonicalCheckEntry{
	// TLS 1.0 / 1.1 deprecation equivalents across testssl and sslyze.
	"testssl:tls1":                            {key: "tls:deprecated_tls_1_0", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"sslyze:protocol:tls_1_0_cipher_suites":   {key: "tls:deprecated_tls_1_0", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"testssl:tls1_1":                          {key: "tls:deprecated_tls_1_1", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"sslyze:protocol:tls_1_1_cipher_suites":   {key: "tls:deprecated_tls_1_1", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"testssl:sslv2":                           {key: "tls:insecure_sslv2", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"sslyze:protocol:ssl_2_0_cipher_suites":   {key: "tls:insecure_sslv2", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"testssl:sslv3":                           {key: "tls:insecure_sslv3", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"sslyze:protocol:ssl_3_0_cipher_suites":   {key: "tls:insecure_sslv3", cwe: []string{"CWE-326"}, owasp: []string{"A02:2021"}},
	"testssl:cert_chain_of_trust":             {key: "tls:untrusted_certificate_chain", cwe: []string{"CWE-295"}, owasp: []string{"A07:2021"}},
	"sslyze:certificate":                      {key: "tls:certificate_validation", cwe: []string{"CWE-295"}, owasp: []string{"A07:2021"}},

	// Web security header equivalents across ZAP and Nuclei.
	"zap:10021": {key: "web:missing_x_content_type_options", cwe: []string{"CWE-693"}, owasp: []string{"A05:2021"}},
	"nuclei:http-missing-security-headers:x-content-type-options": {key: "web:missing_x_content_type_options", cwe: []string{"CWE-693"}, owasp: []string{"A05:2021"}},
	"zap:10020": {key: "web:missing_x_frame_options", cwe: []string{"CWE-1021"}, owasp: []string{"A05:2021"}},
	"nuclei:http-missing-security-headers:x-frame-options": {key: "web:missing_x_frame_options", cwe: []string{"CWE-1021"}, owasp: []string{"A05:2021"}},
	"zap:10035": {key: "web:missing_hsts", cwe: []string{"CWE-319"}, owasp: []string{"A02:2021"}},
	"nuclei:http-missing-security-headers:strict-transport-security": {key: "web:missing_hsts", cwe: []string{"CWE-319"}, owasp: []string{"A02:2021"}},
	"zap:10038": {key: "web:missing_csp", cwe: []string{"CWE-693"}, owasp: []string{"A05:2021"}},
	"nuclei:http-missing-security-headers:content-security-policy": {key: "web:missing_csp", cwe: []string{"CWE-693"}, owasp: []string{"A05:2021"}},
}

// CorrelateFindings deduplicates observations across tools into CorrelatedFinding
// records, scores confidence from independent engine_family corroboration, and
// preserves prior findings and human decisions across rescans.
//
// Each observation is linked to ReconStepResult by matching obs.Tool (case-insensitive)
// against step.Tool. If no matching step exists or any matching step has status !=
// "completed", the observation is treated as not completed: it still emits new
// findings and unions sources/CWE/OWASP onto matching priors, but it never raises
// a prior finding's confidence or replaces its evidence references.
func CorrelateFindings(obs []contracts.Observation, steps []ReconStepResult, prior []contracts.CorrelatedFinding) ([]contracts.CorrelatedFinding, error) {
	completedByTool := buildToolCompletionIndex(steps)

	priorByFP := make(map[string]contracts.CorrelatedFinding, len(prior))
	var order []string
	for _, pf := range prior {
		if _, exists := priorByFP[pf.Fingerprint]; !exists {
			order = append(order, pf.Fingerprint)
		}
		priorByFP[pf.Fingerprint] = cloneCorrelatedFinding(pf)
	}

	grouped := make(map[string][]contracts.Observation)
	for i, o := range obs {
		if err := validateObservationForCorrelation(o); err != nil {
			return nil, fmt.Errorf("observation[%d]: %w", i, err)
		}
		fp := ObservationFingerprint(o)
		if _, exists := grouped[fp]; !exists {
			if _, hasPrior := priorByFP[fp]; !hasPrior {
				order = append(order, fp)
			}
		}
		grouped[fp] = append(grouped[fp], o)
	}

	if len(order) == 0 {
		return []contracts.CorrelatedFinding{}, nil
	}
	sort.Strings(order)

	out := make([]contracts.CorrelatedFinding, 0, len(order))
	for _, fp := range order {
		group := grouped[fp]
		pf, hasPrior := priorByFP[fp]
		if len(group) == 0 && hasPrior {
			out = append(out, pf)
			continue
		}
		cf := mergeObservationGroup(fp, group, pf, hasPrior, completedByTool)
		out = append(out, cf)
	}
	return out, nil
}

func buildToolCompletionIndex(steps []ReconStepResult) map[string]bool {
	idx := make(map[string]bool, len(steps))
	for _, s := range steps {
		tool := strings.ToLower(strings.TrimSpace(s.Tool))
		if tool == "" {
			continue
		}
		if s.Status != "completed" {
			idx[tool] = false
			continue
		}
		if prev, seen := idx[tool]; !seen {
			idx[tool] = true
		} else {
			idx[tool] = prev && true
		}
	}
	return idx
}

func isObservationCompleted(o contracts.Observation, completedByTool map[string]bool) bool {
	tool := strings.ToLower(strings.TrimSpace(o.Tool))
	done, ok := completedByTool[tool]
	return ok && done
}

func validateObservationForCorrelation(o contracts.Observation) error {
	if strings.TrimSpace(o.Tool) == "" {
		return fmt.Errorf("tool is required")
	}
	if strings.TrimSpace(o.ToolVersion) == "" {
		return fmt.Errorf("tool_version is required")
	}
	if strings.TrimSpace(o.EngineFamily) == "" {
		return fmt.Errorf("engine_family is required")
	}
	if strings.TrimSpace(o.Target) == "" {
		return fmt.Errorf("target is required")
	}
	if strings.TrimSpace(o.CheckID) == "" {
		return fmt.Errorf("check_id is required")
	}
	if strings.TrimSpace(o.EvidenceRef) == "" {
		return fmt.Errorf("evidence_ref is required")
	}
	if o.EvidenceSHA256 != "" && !isLowerHex64(o.EvidenceSHA256) {
		return fmt.Errorf("evidence_sha256 must be 64 lowercase hex chars")
	}
	if severityRank(o.Severity) < 0 {
		return fmt.Errorf("unknown severity %q", o.Severity)
	}
	if tierWeight(o.Tier) < 0 {
		return fmt.Errorf("unknown tier %q", o.Tier)
	}
	return nil
}

// ObservationFingerprint computes a deterministic SHA-256 fingerprint for o.
// It always includes the normalized target (even for unmapped fallback checks),
// preserves URL path case, and separates distinct HTTP methods and parameter names.
func ObservationFingerprint(o contracts.Observation) string {
	canonKey, _, _ := canonicalizeCheck(o.Category, o.CheckID)
	normTarget := normalizeTarget(o.Target)
	method := extractMethod(o)
	param := extractParam(o)

	payload := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(o.Category)),
		normTarget,
		canonKey,
		method,
		param,
	}, "|")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func canonicalizeCheck(category, checkID string) (string, []string, []string) {
	normID := strings.ToLower(strings.TrimSpace(checkID))
	if entry, ok := canonicalCheckMap[normID]; ok {
		return entry.key, entry.cwe, entry.owasp
	}
	normCat := strings.ToLower(strings.TrimSpace(category))
	return normCat + ":" + normID, nil, nil
}

// normalizeTarget lowercases scheme and host, strips default :80/:443 ports,
// strips query/fragment, and preserves URL path case-sensitivity.
func normalizeTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Host != "" {
			scheme := strings.ToLower(u.Scheme)
			host := strings.ToLower(u.Hostname())
			port := u.Port()
			if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
				port = ""
			}
			hostPort := host
			if port != "" {
				hostPort = net.JoinHostPort(host, port)
			}
			path := u.EscapedPath()
			if path == "" {
				path = "/"
			}
			return scheme + "://" + hostPort + path
		}
	}
	if slash := strings.IndexByte(t, '/'); slash >= 0 {
		return strings.ToLower(t[:slash]) + t[slash:]
	}
	return strings.ToLower(t)
}

func extractMethod(o contracts.Observation) string {
	if o.Metadata != nil {
		if m, ok := o.Metadata["method"].(string); ok && strings.TrimSpace(m) != "" {
			upper := strings.ToUpper(strings.TrimSpace(m))
			if upper == "GET" {
				return ""
			}
			return upper
		}
	}
	if req := strings.TrimSpace(o.Request); req != "" {
		firstLine := strings.SplitN(req, "\n", 2)[0]
		fields := strings.Fields(firstLine)
		if len(fields) >= 2 && (strings.HasPrefix(fields[1], "/") || strings.Contains(fields[1], "://")) {
			m := strings.ToUpper(fields[0])
			if m == "GET" {
				return ""
			}
			return m
		}
	}
	return ""
}

func extractParam(o contracts.Observation) string {
	if o.Metadata == nil {
		return ""
	}
	for _, key := range []string{"param", "parameter"} {
		if v, ok := o.Metadata[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func mergeObservationGroup(
	fp string,
	group []contracts.Observation,
	prior contracts.CorrelatedFinding,
	hasPrior bool,
	completedByTool map[string]bool,
) contracts.CorrelatedFinding {
	sourceSet := make(map[string]struct{})
	sourceVersionSet := make(map[contracts.SourceVersion]struct{})
	cweSet := make(map[string]struct{})
	owaspSet := make(map[string]struct{})
	priorSourceSet := make(map[string]struct{})

	priorFamilies := make(map[string]struct{})
	if hasPrior {
		for _, s := range prior.Sources {
			if s = strings.TrimSpace(s); s != "" {
				sourceSet[s] = struct{}{}
				priorSourceSet[strings.ToLower(s)] = struct{}{}
				if fam, ok := knownToolEngineFamily[strings.ToLower(s)]; ok {
					priorFamilies[fam] = struct{}{}
				}
			}
		}
		for _, sv := range prior.SourceVersions {
			t := strings.TrimSpace(sv.Tool)
			v := strings.TrimSpace(sv.Version)
			if t != "" && v != "" {
				sourceVersionSet[contracts.SourceVersion{Tool: t, Version: v}] = struct{}{}
			}
		}
		for _, c := range prior.CWE {
			if c = strings.TrimSpace(c); c != "" {
				cweSet[c] = struct{}{}
			}
		}
		for _, w := range prior.OWASP {
			if w = strings.TrimSpace(w); w != "" {
				owaspSet[w] = struct{}{}
			}
		}
	}

	// Deterministic ordering of group observations so tie-breaking is order-independent.
	sortedGroup := append([]contracts.Observation(nil), group...)
	sort.Slice(sortedGroup, func(i, j int) bool {
		if si, sj := severityRank(sortedGroup[i].Severity), severityRank(sortedGroup[j].Severity); si != sj {
			return si > sj
		}
		if ti, tj := tierWeight(sortedGroup[i].Tier), tierWeight(sortedGroup[j].Tier); ti != tj {
			return ti > tj
		}
		if sortedGroup[i].Tool != sortedGroup[j].Tool {
			return sortedGroup[i].Tool < sortedGroup[j].Tool
		}
		return sortedGroup[i].EvidenceRef < sortedGroup[j].EvidenceRef
	})

	completedFamilies := make(map[string]struct{})
	completedNewFamilies := make(map[string]struct{})
	bestSev := strings.ToLower(strings.TrimSpace(sortedGroup[0].Severity))
	var completedBestTier contracts.Tier
	completedHasEvidence := false
	hasCompletedObs := false

	var completedBest *contracts.Observation

	for i := range sortedGroup {
		o := &sortedGroup[i]
		sourceSet[o.Tool] = struct{}{}
		sourceVersionSet[contracts.SourceVersion{Tool: o.Tool, Version: o.ToolVersion}] = struct{}{}

		normSev := strings.ToLower(strings.TrimSpace(o.Severity))
		if severityRank(normSev) > severityRank(bestSev) {
			bestSev = normSev
		}

		_, defCWE, defOWASP := canonicalizeCheck(o.Category, o.CheckID)
		for _, c := range defCWE {
			cweSet[c] = struct{}{}
		}
		for _, w := range defOWASP {
			owaspSet[w] = struct{}{}
		}
		addMetadataTags(cweSet, o.Metadata, "cwe")
		addMetadataTags(owaspSet, o.Metadata, "owasp")

		if isObservationCompleted(*o, completedByTool) {
			fam := strings.ToLower(strings.TrimSpace(o.EngineFamily))
			completedFamilies[fam] = struct{}{}
			if !hasCompletedObs || tierWeight(o.Tier) > tierWeight(completedBestTier) {
				completedBestTier = o.Tier
			}
			if strings.TrimSpace(o.Request) != "" && strings.TrimSpace(o.Response) != "" {
				completedHasEvidence = true
			}
			hasCompletedObs = true
			if completedBest == nil {
				completedBest = o
			}
			if _, inPriorTool := priorSourceSet[strings.ToLower(strings.TrimSpace(o.Tool))]; !inPriorTool {
				if _, inPriorFam := priorFamilies[fam]; !inPriorFam {
					completedNewFamilies[fam] = struct{}{}
				}
			}
		}
	}

	sources := sortedKeys(sourceSet)
	sourceVersions := make([]contracts.SourceVersion, 0, len(sourceVersionSet))
	for sv := range sourceVersionSet {
		sourceVersions = append(sourceVersions, sv)
	}
	sort.Slice(sourceVersions, func(i, j int) bool {
		if sourceVersions[i].Tool != sourceVersions[j].Tool {
			return sourceVersions[i].Tool < sourceVersions[j].Tool
		}
		return sourceVersions[i].Version < sourceVersions[j].Version
	})
	cwes := sortedKeys(cweSet)
	owasps := sortedKeys(owaspSet)

	corroboration := len(completedFamilies)
	if corroboration < 1 {
		corroboration = 1
	}
	if hasPrior {
		corroboration = prior.CorroborationCount
		if len(completedNewFamilies) > 0 {
			corroboration += len(completedNewFamilies)
		}
		if corroboration < prior.CorroborationCount {
			corroboration = prior.CorroborationCount
		}
		normPriorSev := strings.ToLower(strings.TrimSpace(prior.Severity))
		if severityRank(normPriorSev) > severityRank(bestSev) {
			bestSev = normPriorSev
		}
	}

	var confidence float64
	if !hasCompletedObs {
		if hasPrior {
			// Failed, skipped, or unlinked observations must never raise or lower prior confidence.
			confidence = prior.Confidence
		} else {
			// Fresh finding with only non-completed observations gets minimal unverified baseline.
			confidence = 0.25
		}
	} else {
		confidence = computeConfidence(completedBestTier, completedHasEvidence, corroboration)
		if hasPrior && confidence < prior.Confidence {
			confidence = prior.Confidence
		}
	}

	// Human decisions come strictly from prior; tool observations can never set them.
	verificationStatus := "none"
	reviewStatus := "pending"
	if hasPrior {
		if prior.VerificationStatus != "" {
			verificationStatus = prior.VerificationStatus
		}
		if prior.ReviewStatus != "" {
			reviewStatus = prior.ReviewStatus
		}
		if verificationStatus == "verified" {
			confidence = 1.0
		}
	}

	// Keep prior evidence refs if the only new observations come from non-completed steps;
	// preserve existing RedactedEvidenceRef so raw completed refs never clobber redaction.
	rawRef := sortedGroup[0].EvidenceRef
	rawSHA := sortedGroup[0].EvidenceSHA256
	redactedRef := sortedGroup[0].EvidenceRef
	redactedSHA := sortedGroup[0].EvidenceSHA256
	checkID := sortedGroup[0].CheckID
	findingID := "finding-" + fp[:16]

	if hasPrior {
		findingID = prior.FindingID
		checkID = prior.CheckID
		redactedRef = prior.RedactedEvidenceRef
		redactedSHA = prior.RedactedEvidenceSHA256
		if !hasCompletedObs {
			rawRef = prior.RawEvidenceRef
			rawSHA = prior.RawEvidenceSHA256
		} else if completedBest != nil {
			rawRef = completedBest.EvidenceRef
			rawSHA = completedBest.EvidenceSHA256
			if redactedRef == "" {
				redactedRef = completedBest.EvidenceRef
				redactedSHA = completedBest.EvidenceSHA256
			}
		}
	}

	return contracts.CorrelatedFinding{
		Version:                correlatedFindingVersion,
		FindingID:              findingID,
		Fingerprint:            fp,
		Sources:                sources,
		SourceVersions:         sourceVersions,
		CorroborationCount:     corroboration,
		VerificationStatus:     verificationStatus,
		ReviewStatus:           reviewStatus,
		Confidence:             confidence,
		Severity:               bestSev,
		CheckID:                checkID,
		CWE:                    cwes,
		OWASP:                  owasps,
		RawEvidenceRef:         rawRef,
		RedactedEvidenceRef:    redactedRef,
		RawEvidenceSHA256:      rawSHA,
		RedactedEvidenceSHA256: redactedSHA,
	}
}

func computeConfidence(tier contracts.Tier, hasEvidence bool, corroboration int) float64 {
	score := tierWeight(tier)
	if hasEvidence {
		score += 0.10
	}
	if corroboration > 1 {
		score += 0.15 * float64(corroboration-1)
	}
	if score > 0.95 {
		score = 0.95
	}
	if score < 0 {
		score = 0
	}
	return float64(int(score*1000+0.5)) / 1000
}

func tierWeight(t contracts.Tier) float64 {
	switch t {
	case contracts.TierPassive:
		return 0.50
	case contracts.TierSafeActive:
		return 0.65
	case contracts.TierIntrusive:
		return 0.75
	default:
		return -1
	}
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return -1
	}
}

func addMetadataTags(dst map[string]struct{}, meta map[string]any, key string) {
	if meta == nil {
		return
	}
	val, ok := meta[key]
	if !ok || val == nil {
		return
	}
	switch v := val.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			dst[s] = struct{}{}
		}
	case []string:
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				dst[s] = struct{}{}
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					dst[s] = struct{}{}
				}
			}
		}
	}
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func cloneCorrelatedFinding(f contracts.CorrelatedFinding) contracts.CorrelatedFinding {
	cp := f
	cp.Sources = append([]string(nil), f.Sources...)
	cp.SourceVersions = append([]contracts.SourceVersion(nil), f.SourceVersions...)
	if f.CWE == nil {
		cp.CWE = []string{}
	} else {
		cp.CWE = append([]string(nil), f.CWE...)
	}
	if f.OWASP == nil {
		cp.OWASP = []string{}
	} else {
		cp.OWASP = append([]string(nil), f.OWASP...)
	}
	return cp
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
