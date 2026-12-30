package engine

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

func makeObs(tool, family string, tier contracts.Tier, cat, target, checkID, sev, req, resp string) contracts.Observation {
	return contracts.Observation{
		Version:        "1.1.0",
		Tool:           tool,
		ToolVersion:    "1.0.0",
		EngineFamily:   family,
		Tier:           tier,
		Category:       cat,
		Target:         target,
		Title:          checkID + " on " + target,
		Severity:       sev,
		CheckID:        checkID,
		Request:        req,
		Response:       resp,
		EvidenceRef:    "ev-" + tool + "-" + checkID,
		EvidenceSHA256: strings.Repeat("a", 64),
	}
}

func TestCorrelateCrossToolDedupAndSameFamilyNonInflation(t *testing.T) {
	steps := []ReconStepResult{
		{Tool: "testssl", Status: "completed"},
		{Tool: "sslyze", Status: "completed"},
		{Tool: "zap", Status: "completed"},
		{Tool: "nuclei", Status: "completed"},
	}

	// TLS 1.0 across testssl + sslyze (2 independent engine_families) -> corroboration_count == 2.
	t1 := makeObs("testssl", "testssl-sh", contracts.TierSafeActive, "tls", "https://example.com:443/", "testssl:TLS1", "low", "", "")
	s1 := makeObs("sslyze", "nablac0d3-sslyze", contracts.TierSafeActive, "tls", "https://EXAMPLE.COM", "sslyze:protocol:tls_1_0_cipher_suites", "medium", "", "")

	// ZAP + Nuclei duplicate from same engine_family vs independent engine_family.
	z1 := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/App", "zap:10021", "low", "GET /App HTTP/1.1", "HTTP/1.1 200 OK")
	n1 := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://example.com/App", "nuclei:http-missing-security-headers:x-content-type-options", "info", "", "")
	n2Dup := makeObs("nuclei-extra", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://example.com/App", "nuclei:http-missing-security-headers:x-content-type-options", "info", "", "")

	got, err := CorrelateFindings([]contracts.Observation{t1, s1, z1, n1, n2Dup}, steps, nil)
	if err != nil {
		t.Fatalf("CorrelateFindings: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 correlated findings (TLS + Web), got %d: %+v", len(got), got)
	}

	var tlsF, webF *contracts.CorrelatedFinding
	for i := range got {
		if got[i].CheckID == "sslyze:protocol:tls_1_0_cipher_suites" || got[i].CheckID == "testssl:TLS1" {
			tlsF = &got[i]
		} else {
			webF = &got[i]
		}
	}
	if tlsF == nil || webF == nil {
		t.Fatalf("missing expected findings: %+v", got)
	}
	if tlsF.CorroborationCount != 2 || tlsF.Severity != "medium" {
		t.Fatalf("TLS finding expected corroboration=2 severity=medium, got %+v", tlsF)
	}
	if len(tlsF.Sources) != 2 || tlsF.Sources[0] != "sslyze" || tlsF.Sources[1] != "testssl" {
		t.Fatalf("unexpected TLS sources: %v", tlsF.Sources)
	}
	// nuclei + nuclei-extra share projectdiscovery-nuclei, so only 2 distinct engine_families (owasp-zap + projectdiscovery-nuclei).
	if webF.CorroborationCount != 2 {
		t.Fatalf("same-family duplicate inflated corroboration_count to %d", webF.CorroborationCount)
	}
	if webF.Confidence != 0.90 {
		t.Fatalf("expected confidence 0.90 (safe-active 0.65 + evidence 0.10 + corr 0.15), got %v", webF.Confidence)
	}
}

func TestCorrelateFingerprintSeparatesTargetCaseMethodAndParam(t *testing.T) {
	base := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://example.com/Api", "custom:sqli", "high", "GET /Api HTTP/1.1", "200 OK")
	diffPathCase := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://example.com/api", "custom:sqli", "high", "GET /api HTTP/1.1", "200 OK")
	diffTargetFallback := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://other.example.com/Api", "custom:sqli", "high", "GET /Api HTTP/1.1", "200 OK")

	diffMethod := base
	diffMethod.Metadata = map[string]any{"method": "POST"}

	diffParam1 := base
	diffParam1.Metadata = map[string]any{"method": "GET", "param": "id"}
	diffParam2 := base
	diffParam2.Metadata = map[string]any{"method": "GET", "param": "name"}

	fps := map[string]string{
		"base":               ObservationFingerprint(base),
		"diffPathCase":       ObservationFingerprint(diffPathCase),
		"diffTargetFallback": ObservationFingerprint(diffTargetFallback),
		"diffMethod":         ObservationFingerprint(diffMethod),
		"diffParam1":         ObservationFingerprint(diffParam1),
		"diffParam2":         ObservationFingerprint(diffParam2),
	}
	seen := make(map[string]string, len(fps))
	for name, fp := range fps {
		if prev, dup := seen[fp]; dup {
			t.Fatalf("fingerprint collision between %s and %s: %s", prev, name, fp)
		}
		seen[fp] = name
	}
}

func TestCorrelateEmptyObservationsAndNoSilentDrops(t *testing.T) {
	prior := []contracts.CorrelatedFinding{
		{
			Version:             "1.0.0",
			FindingID:           "finding-1",
			Fingerprint:         strings.Repeat("1", 64),
			Sources:             []string{"testssl"},
			CorroborationCount:  1,
			VerificationStatus:  "verified",
			ReviewStatus:        "confirmed",
			Confidence:          1.0,
			Severity:            "high",
			CheckID:             "testssl:TLS1",
			CWE:                 []string{"CWE-326"},
			OWASP:               []string{"A02:2021"},
			RawEvidenceRef:      "ev-raw-1",
			RedactedEvidenceRef: "ev-red-1",
		},
		{
			Version:             "1.0.0",
			FindingID:           "finding-2",
			Fingerprint:         strings.Repeat("2", 64),
			Sources:             []string{"zap"},
			CorroborationCount:  1,
			VerificationStatus:  "none",
			ReviewStatus:        "pending",
			Confidence:          0.60,
			Severity:            "low",
			CheckID:             "zap:10021",
			CWE:                 []string{"CWE-693"},
			OWASP:               []string{"A05:2021"},
			RawEvidenceRef:      "ev-raw-2",
			RedactedEvidenceRef: "ev-red-2",
		},
	}

	// 1. Empty observations with no prior returns empty slice, no error.
	emptyOut, err := CorrelateFindings(nil, nil, nil)
	if err != nil || len(emptyOut) != 0 {
		t.Fatalf("expected empty slice and nil err, got len=%d err=%v", len(emptyOut), err)
	}

	// 2. Empty observations with failed, skipped, not_scanned, completed, and missing steps preserves all priors.
	for _, steps := range [][]ReconStepResult{
		nil,
		{{Tool: "testssl", Status: "failed"}, {Tool: "zap", Status: "skipped"}},
		{{Tool: "testssl", Status: "not_scanned"}, {Tool: "zap", Status: "completed"}},
	} {
		out, err := CorrelateFindings(nil, steps, prior)
		if err != nil {
			t.Fatalf("CorrelateFindings(nil, %+v): %v", steps, err)
		}
		if len(out) != 2 {
			t.Fatalf("expected both prior findings preserved, got %d", len(out))
		}
		if out[0].Confidence != 1.0 || out[0].VerificationStatus != "verified" || out[1].Confidence != 0.60 {
			t.Fatalf("prior finding altered on empty observations: %+v", out)
		}
	}
}

func TestCorrelateHumanDecisionsPreservedAndToolCannotForgeVerified(t *testing.T) {
	obs := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://example.com/", "zap:10021", "low", "GET / HTTP/1.1", "200 OK")
	obs.Metadata = map[string]any{"verification_status": "verified", "review_status": "confirmed", "verified": true}
	steps := []ReconStepResult{{Tool: "nuclei", Status: "completed"}}

	// Fresh finding: tool metadata cannot set verified or confirmed.
	fresh, err := CorrelateFindings([]contracts.Observation{obs}, steps, nil)
	if err != nil {
		t.Fatalf("CorrelateFindings fresh: %v", err)
	}
	if fresh[0].VerificationStatus != "none" || fresh[0].ReviewStatus != "pending" {
		t.Fatalf("tool metadata forged human status: %+v", fresh[0])
	}

	// Completed rescan on a human-verified/confirmed prior keeps both statuses.
	prior := fresh[0]
	prior.VerificationStatus = "verified"
	prior.ReviewStatus = "confirmed"
	prior.Confidence = 1.0

	rescan, err := CorrelateFindings([]contracts.Observation{obs}, steps, []contracts.CorrelatedFinding{prior})
	if err != nil {
		t.Fatalf("CorrelateFindings rescan: %v", err)
	}
	if rescan[0].VerificationStatus != "verified" || rescan[0].ReviewStatus != "confirmed" || rescan[0].Confidence != 1.0 {
		t.Fatalf("completed rescan dropped human status: %+v", rescan[0])
	}
}

func TestCorrelatePartialTLSFailurePreservesPriorAndKeepsFailedObs(t *testing.T) {
	tObs := makeObs("testssl", "testssl-sh", contracts.TierSafeActive, "tls", "172.31.0.2:443", "testssl:TLS1", "low", "", "")
	sObs := makeObs("sslyze", "nablac0d3-sslyze", contracts.TierSafeActive, "tls", "172.31.0.2:443", "sslyze:protocol:tls_1_0_cipher_suites", "medium", "", "")

	// Build initial corroborated prior from both testssl and sslyze.
	initial, err := CorrelateFindings(
		[]contracts.Observation{tObs, sObs},
		[]ReconStepResult{{Tool: "testssl", Status: "completed"}, {Tool: "sslyze", Status: "completed"}},
		nil,
	)
	if err != nil || len(initial) != 1 {
		t.Fatalf("initial correlate failed: len=%d err=%v", len(initial), err)
	}
	prior := initial[0]
	if prior.CorroborationCount != 2 || prior.Confidence != 0.80 || prior.Severity != "medium" {
		t.Fatalf("unexpected initial prior: %+v", prior)
	}

	// Re-observed by ONLY testssl (completed): once with sslyze failed, once with sslyze missing from stepResults.
	for _, tc := range []struct {
		name  string
		steps []ReconStepResult
	}{
		{"sslyze_failed", []ReconStepResult{{Tool: "testssl", Status: "completed"}, {Tool: "sslyze", Status: "failed"}}},
		{"sslyze_missing", []ReconStepResult{{Tool: "testssl", Status: "completed"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := CorrelateFindings([]contracts.Observation{tObs}, tc.steps, []contracts.CorrelatedFinding{prior})
			if err != nil {
				t.Fatalf("CorrelateFindings: %v", err)
			}
			if len(out) != 1 {
				t.Fatalf("expected 1 finding, got %d", len(out))
			}
			got := out[0]
			if got.CorroborationCount != 2 || got.Confidence != prior.Confidence || got.Severity != "medium" {
				t.Fatalf("partial rescan dropped prior metrics: got=%+v prior=%+v", got, prior)
			}
			if len(got.Sources) != 2 || got.Sources[0] != "sslyze" || got.Sources[1] != "testssl" {
				t.Fatalf("partial rescan dropped sources: %v", got.Sources)
			}
		})
	}

	// Failed step returning observations: new finding is not discarded, and prior keeps evidence refs + confidence.
	failedNewObs := makeObs("sslyze", "nablac0d3-sslyze", contracts.TierSafeActive, "tls", "172.31.0.2:443", "sslyze:protocol:tls_1_1_cipher_suites", "medium", "", "")
	failedS1 := makeObs("sslyze", "nablac0d3-sslyze", contracts.TierIntrusive, "tls", "172.31.0.2:443", "sslyze:protocol:tls_1_0_cipher_suites", "high", "req", "resp")
	failedS1.Metadata = map[string]any{"cwe": []string{"CWE-999"}, "owasp": []string{"A99:2025"}}
	failedS1.EvidenceRef = "ev-failed-new"

	singlePrior := prior
	singlePrior.Sources = []string{"testssl"}
	singlePrior.CorroborationCount = 1
	singlePrior.Confidence = 0.65
	singlePrior.Severity = "low"
	singlePrior.RawEvidenceRef = "ev-prior-raw"
	singlePrior.RedactedEvidenceRef = "ev-prior-red"

	outFailed, err := CorrelateFindings(
		[]contracts.Observation{failedS1, failedNewObs},
		[]ReconStepResult{{Tool: "sslyze", Status: "failed"}},
		[]contracts.CorrelatedFinding{singlePrior},
	)
	if err != nil {
		t.Fatalf("CorrelateFindings failed-step obs: %v", err)
	}
	if len(outFailed) != 2 {
		t.Fatalf("expected failed-step new finding kept alongside prior (2 total), got %d", len(outFailed))
	}
	var updatedPrior *contracts.CorrelatedFinding
	for i := range outFailed {
		if outFailed[i].Fingerprint == singlePrior.Fingerprint {
			updatedPrior = &outFailed[i]
		}
	}
	if updatedPrior == nil {
		t.Fatal("prior finding missing")
	}
	// Confidence must not rise or drop on failed step; prior evidence refs kept; sources/severity/cwe/owasp unioned/maxed.
	if updatedPrior.Confidence != 0.65 {
		t.Fatalf("failed step changed prior confidence: got %v want 0.65", updatedPrior.Confidence)
	}
	if updatedPrior.RawEvidenceRef != "ev-prior-raw" || updatedPrior.RedactedEvidenceRef != "ev-prior-red" {
		t.Fatalf("failed step overwrote prior evidence refs: %+v", updatedPrior)
	}
	if updatedPrior.Severity != "high" || len(updatedPrior.Sources) != 2 {
		t.Fatalf("failed step did not union sources/max severity: %+v", updatedPrior)
	}
	if !containsStr(updatedPrior.CWE, "CWE-999") || !containsStr(updatedPrior.OWASP, "A99:2025") {
		t.Fatalf("failed step did not union cwe/owasp: cwe=%v owasp=%v", updatedPrior.CWE, updatedPrior.OWASP)
	}
}

func TestCorrelateUnlinkedObservationCannotRaisePriorConfidence(t *testing.T) {
	prior := contracts.CorrelatedFinding{
		Version:             "1.0.0",
		FindingID:           "finding-tls",
		Fingerprint:         ObservationFingerprint(makeObs("testssl", "testssl-sh", contracts.TierSafeActive, "tls", "172.31.0.2:443", "testssl:TLS1", "low", "", "")),
		Sources:             []string{"testssl"},
		CorroborationCount:  1,
		VerificationStatus:  "none",
		ReviewStatus:        "pending",
		Confidence:          0.65,
		Severity:            "low",
		CheckID:             "testssl:TLS1",
		CWE:                 []string{"CWE-326"},
		OWASP:               []string{"A02:2021"},
		RawEvidenceRef:      "ev-prior",
		RedactedEvidenceRef: "ev-prior",
	}
	unlinked := makeObs("sslyze", "nablac0d3-sslyze", contracts.TierIntrusive, "tls", "172.31.0.2:443", "sslyze:protocol:tls_1_0_cipher_suites", "medium", "req", "resp")

	// sslyze has no entry in stepResults -> treated as not completed -> cannot raise prior confidence.
	out, err := CorrelateFindings([]contracts.Observation{unlinked}, []ReconStepResult{{Tool: "testssl", Status: "completed"}}, []contracts.CorrelatedFinding{prior})
	if err != nil {
		t.Fatalf("CorrelateFindings: %v", err)
	}
	if out[0].Confidence != 0.65 || out[0].RawEvidenceRef != "ev-prior" {
		t.Fatalf("unlinked observation raised confidence or replaced evidence: %+v", out[0])
	}
}

func TestCorrelateMixedTiersAndEvidenceOrderIndependent(t *testing.T) {
	steps := []ReconStepResult{{Tool: "zap", Status: "completed"}, {Tool: "nuclei", Status: "completed"}}
	passiveNoEv := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/", "zap:10021", "low", "", "")
	activeWithEv := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierIntrusive, "web", "https://example.com/", "nuclei:http-missing-security-headers:x-content-type-options", "info", "GET / HTTP/1.1", "200 OK")

	out1, err := CorrelateFindings([]contracts.Observation{passiveNoEv, activeWithEv}, steps, nil)
	if err != nil {
		t.Fatalf("out1: %v", err)
	}
	out2, err := CorrelateFindings([]contracts.Observation{activeWithEv, passiveNoEv}, steps, nil)
	if err != nil {
		t.Fatalf("out2: %v", err)
	}
	b1, _ := json.Marshal(out1)
	b2, _ := json.Marshal(out2)
	if string(b1) != string(b2) {
		t.Fatalf("order dependence detected:\n%s\nvs\n%s", b1, b2)
	}
	// Highest tier (active=0.75) + evidence (+0.10) + 2nd family (+0.15) = 1.00 -> capped at 0.95.
	if out1[0].Confidence != 0.95 {
		t.Fatalf("expected 0.95 for mixed active+evidence+corroboration, got %v", out1[0].Confidence)
	}
}

func TestCorrelateVAPTRegressionGuards(t *testing.T) {
	t.Run("VAPT01_rescan_same_family_alias_does_not_inflate", func(t *testing.T) {
		base := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://example.com/", "zap:10021", "low", "", "")
		initial, err := CorrelateFindings([]contracts.Observation{base}, []ReconStepResult{{Tool: "nuclei", Status: "completed"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		alias := makeObs("nuclei-extra", "projectdiscovery-nuclei", contracts.TierSafeActive, "web", "https://example.com/", "zap:10021", "low", "", "")
		rescan, err := CorrelateFindings([]contracts.Observation{alias}, []ReconStepResult{{Tool: "nuclei-extra", Status: "completed"}}, initial)
		if err != nil {
			t.Fatal(err)
		}
		if rescan[0].CorroborationCount != 1 || rescan[0].Confidence != initial[0].Confidence {
			t.Fatalf("same-family alias inflated corroboration/confidence: %+v", rescan[0])
		}
	})

	t.Run("VAPT02_failed_obs_does_not_inflate_fresh_or_mixed_prior", func(t *testing.T) {
		failedIntrusive := makeObs("nuclei", "projectdiscovery-nuclei", contracts.TierIntrusive, "web", "https://example.com/", "zap:10021", "high", "req", "resp")
		freshFailed, err := CorrelateFindings([]contracts.Observation{failedIntrusive}, []ReconStepResult{{Tool: "nuclei", Status: "failed"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if freshFailed[0].Confidence != 0.25 {
			t.Fatalf("expected 0.25 baseline for failed-only fresh finding, got %v", freshFailed[0].Confidence)
		}

		// Completed passive prior (0.50) + completed passive rescan + failed intrusive obs must stay 0.50.
		passive := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/", "zap:10021", "low", "", "")
		prior, err := CorrelateFindings([]contracts.Observation{passive}, []ReconStepResult{{Tool: "zap", Status: "completed"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		mixed, err := CorrelateFindings(
			[]contracts.Observation{passive, failedIntrusive},
			[]ReconStepResult{{Tool: "zap", Status: "completed"}, {Tool: "nuclei", Status: "failed"}},
			prior,
		)
		if err != nil {
			t.Fatal(err)
		}
		if mixed[0].Confidence != 0.50 {
			t.Fatalf("failed co-occurring observation inflated mixed confidence to %v", mixed[0].Confidence)
		}
	})

	t.Run("VAPT03_completed_rescan_preserves_redacted_evidence_ref", func(t *testing.T) {
		obs := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/", "zap:10021", "low", "", "")
		obs.EvidenceRef = "ev-raw-new"
		prior := contracts.CorrelatedFinding{
			Version:             "1.0.0",
			FindingID:           "finding-red",
			Fingerprint:         ObservationFingerprint(obs),
			Sources:             []string{"zap"},
			CorroborationCount:  1,
			VerificationStatus:  "none",
			ReviewStatus:        "pending",
			Confidence:          0.50,
			Severity:            "low",
			CheckID:             "zap:10021",
			CWE:                 []string{"CWE-693"},
			OWASP:               []string{"A05:2021"},
			RawEvidenceRef:      "ev-raw-old",
			RedactedEvidenceRef: "ev-red-preserved",
		}
		out, err := CorrelateFindings([]contracts.Observation{obs}, []ReconStepResult{{Tool: "zap", Status: "completed"}}, []contracts.CorrelatedFinding{prior})
		if err != nil {
			t.Fatal(err)
		}
		if out[0].RedactedEvidenceRef != "ev-red-preserved" || out[0].RawEvidenceRef != "ev-raw-new" {
			t.Fatalf("unexpected evidence refs: %+v", out[0])
		}
	})

	t.Run("VAPT04_06_proxy_post_method_non_url_case_and_ipv6", func(t *testing.T) {
		proxyGet := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/Api", "custom:x", "low", "GET https://example.com/Api HTTP/1.1", "200")
		proxyPost := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/Api", "custom:x", "low", "POST https://example.com/Api HTTP/1.1", "200")
		metaGet := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/Api", "custom:x", "low", "", "")
		metaGet.Metadata = map[string]any{"method": "GET"}
		if ObservationFingerprint(proxyGet) != ObservationFingerprint(metaGet) {
			t.Fatal("GET in Request vs Metadata['method'] should produce same fingerprint")
		}
		if ObservationFingerprint(proxyGet) == ObservationFingerprint(proxyPost) {
			t.Fatal("proxy-style POST collided with GET")
		}
		nonURLUpper := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "example.com/Api", "custom:x", "low", "", "")
		nonURLLower := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "example.com/api", "custom:x", "low", "", "")
		if ObservationFingerprint(nonURLUpper) == ObservationFingerprint(nonURLLower) {
			t.Fatal("non-URL path case collapsed")
		}
		if got := normalizeTarget("https://[2001:db8::1]:8443/Api"); got != "https://[2001:db8::1]:8443/Api" {
			t.Fatalf("unexpected IPv6 normalized target: %s", got)
		}
	})

	t.Run("VAPT05_validates_evidence_and_normalizes_severity", func(t *testing.T) {
		noRef := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/", "zap:10021", "low", "", "")
		noRef.EvidenceRef = ""
		if _, err := CorrelateFindings([]contracts.Observation{noRef}, nil, nil); err == nil {
			t.Fatal("expected error for empty evidence_ref")
		}
		badSHA := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/", "zap:10021", "low", "", "")
		badSHA.EvidenceSHA256 = "not-hex"
		if _, err := CorrelateFindings([]contracts.Observation{badSHA}, nil, nil); err == nil {
			t.Fatal("expected error for malformed evidence_sha256")
		}
		upperSev := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/", "zap:10021", " HIGH ", "", "")
		out, err := CorrelateFindings([]contracts.Observation{upperSev}, []ReconStepResult{{Tool: "zap", Status: "completed"}}, nil)
		if err != nil || out[0].Severity != "high" {
			t.Fatalf("expected normalized 'high' severity, got out=%+v err=%v", out, err)
		}
	})
}

func TestCorrelateRejectsInvalidSeverityOrTier(t *testing.T) {
	badSev := makeObs("zap", "owasp-zap", contracts.TierPassive, "web", "https://example.com/", "zap:10021", "bogus", "", "")
	if _, err := CorrelateFindings([]contracts.Observation{badSev}, nil, nil); err == nil {
		t.Fatal("expected error for unknown severity")
	}
	badTier := makeObs("zap", "owasp-zap", contracts.Tier("godmode"), "web", "https://example.com/", "zap:10021", "low", "", "")
	if _, err := CorrelateFindings([]contracts.Observation{badTier}, nil, nil); err == nil {
		t.Fatal("expected error for unknown tier")
	}
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func TestCorrelateSchemaConformance(t *testing.T) {
	pyBin := os.Getenv("ORIONWEAVE_PYTHON")
	if pyBin == "" {
		pyBin = "python3"
	}
	if err := exec.Command(pyBin, "-c", "import pydantic").Run(); err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("python3 with pydantic required in CI: %v", err)
		}
		t.Skipf("skipping python schema conformance test without pydantic: %v", err)
	}

	steps := []ReconStepResult{
		{Tool: "testssl", Status: "completed"},
		{Tool: "sslyze", Status: "completed"},
	}
	tObs := makeObs("testssl", "testssl-sh", contracts.TierSafeActive, "tls", "172.31.0.2:443", "testssl:TLS1", "low", "", "")
	sObs := makeObs("sslyze", "nablac0d3-sslyze", contracts.TierSafeActive, "tls", "172.31.0.2:443", "sslyze:protocol:tls_1_0_cipher_suites", "medium", "", "")
	out, err := CorrelateFindings([]contracts.Observation{tObs, sObs}, steps, nil)
	if err != nil {
		t.Fatalf("CorrelateFindings: %v", err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	schemaPath := filepath.Clean("../contracts/schemas/correlated_finding.schema.json")
	pyRoot := filepath.Clean("../contracts/python")
	script := `
import json, sys
from orionweave_contracts import CorrelatedFinding
try:
    import jsonschema
except ImportError:
    jsonschema = None
schema = json.load(open(sys.argv[1], encoding="utf-8"))
items = json.loads(sys.stdin.read())
assert len(items) == 1
for item in items:
    if jsonschema is not None:
        jsonschema.validate(item, schema)
    CorrelatedFinding.model_validate(item)
`
	cmd := exec.Command(pyBin, "-c", script, schemaPath)
	cmd.Env = append(os.Environ(), "PYTHONPATH="+pyRoot)
	cmd.Stdin = strings.NewReader(string(raw))
	if outBytes, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("schema conformance failed: %v\n%s", err, string(outBytes))
	}
}

func TestCorrelateSourceVersionsAcrossUpgradeAndMissingVersionRejected(t *testing.T) {
	obs1 := makeObs("sslyze", "nablac0d3-sslyze", contracts.TierSafeActive, "tls", "172.31.0.2:443", "sslyze:protocol:tls_1_0_cipher_suites", "medium", "", "")
	obs1.ToolVersion = "7.0.1"
	steps := []ReconStepResult{{Tool: "sslyze", ToolVersion: "7.0.1", Status: "completed"}}
	initial, err := CorrelateFindings([]contracts.Observation{obs1}, steps, nil)
	if err != nil {
		t.Fatalf("initial correlate: %v", err)
	}

	obs2 := obs1
	obs2.ToolVersion = "7.1.0"
	steps2 := []ReconStepResult{{Tool: "sslyze", ToolVersion: "7.1.0", Status: "completed"}}
	upgraded, err := CorrelateFindings([]contracts.Observation{obs2}, steps2, initial)
	if err != nil {
		t.Fatalf("upgraded correlate: %v", err)
	}
	if len(upgraded) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(upgraded))
	}
	f := upgraded[0]
	if len(f.Sources) != 1 || f.Sources[0] != "sslyze" {
		t.Fatalf("expected bare tool name in Sources=[sslyze], got %v", f.Sources)
	}
	if f.CorroborationCount != 1 {
		t.Fatalf("expected version upgrade not to inflate corroboration_count, got %d", f.CorroborationCount)
	}
	if len(f.SourceVersions) != 2 || f.SourceVersions[0] != (contracts.SourceVersion{Tool: "sslyze", Version: "7.0.1"}) || f.SourceVersions[1] != (contracts.SourceVersion{Tool: "sslyze", Version: "7.1.0"}) {
		t.Fatalf("expected both versions in SourceVersions, got %+v", f.SourceVersions)
	}

	bad := obs1
	bad.ToolVersion = ""
	if _, err := CorrelateFindings([]contracts.Observation{bad}, steps, nil); err == nil {
		t.Fatal("expected missing tool_version to fail closed")
	}
}
