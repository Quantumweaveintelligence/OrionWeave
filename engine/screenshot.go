package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

const screenshotSensitiveWarning = "Redacted PNGs may still contain secrets in canvas, img, closed shadow roots, or cross-origin iframes; require human review before LLM or report use."

// ScreenshotConfig controls hostile-page screenshot execution.
// CaptureRaw defaults to false (opt-in only).
type ScreenshotConfig struct {
	CaptureRaw bool
	TimeoutMS  int
	MaxBytes   int
}

// ScreenshotResult records the outcome and host-validated artifact refs for one URL.
// Screenshot captures never count as corroboration, raise finding confidence, or
// overwrite CorrelatedFinding evidence refs.
type ScreenshotResult struct {
	URL                      string `json:"url"`
	Status                   string `json:"status"` // "captured", "blank", "failed"
	Reason                   string `json:"reason,omitempty"`
	HTTPStatus               int    `json:"http_status,omitempty"`
	RedactedPNGPath          string `json:"redacted_png_path,omitempty"`
	RedactedPNGSHA256        string `json:"redacted_png_sha256,omitempty"`
	RawPNGPath               string `json:"raw_png_path,omitempty"`
	RawPNGSHA256             string `json:"raw_png_sha256,omitempty"`
	RedactedSensitiveWarning string `json:"redacted_sensitive_warning,omitempty"`
}

type rawContainerCapture struct {
	URL            string `json:"url"`
	Status         string `json:"status"`
	Reason         string `json:"reason"`
	HTTPStatus     int    `json:"http_status"`
	RedactedPNGB64 string `json:"redacted_png_b64"`
	RawPNGB64      string `json:"raw_png_b64"`
}

// CaptureScreenshots runs the isolated screenshot container for each URL, purges
// expired artifacts, validates PNGs on the host, and records failed/blank states.
func CaptureScreenshots(
	ctx context.Context,
	ctrl *JobController,
	loader *ManifestLoader,
	store *EvidenceStore,
	jobID string,
	scope contracts.ScopeRecord,
	pinnedDNS map[string][]string,
	urls []string,
	cfg ScreenshotConfig,
) ([]ScreenshotResult, error) {
	if store == nil {
		return nil, fmt.Errorf("evidence store is required")
	}
	if err := ValidateSafeJobID(jobID); err != nil {
		return nil, err
	}
	if err := validateJobID(jobID); err != nil {
		return nil, err
	}
	for i := range urls {
		subJobID := fmt.Sprintf("%s-ss-%d", jobID, i)
		if err := validateJobID(subJobID); err != nil {
			return nil, fmt.Errorf("screenshot sub-job id %q invalid: %w", subJobID, err)
		}
	}
	now := ctrl.nowFn()
	if _, err := store.PurgeExpired(now); err != nil {
		return nil, fmt.Errorf("purge expired evidence: %w", err)
	}
	if len(urls) == 0 {
		return []ScreenshotResult{}, nil
	}

	manifest, err := loader.Load("screenshot")
	if err != nil {
		return nil, fmt.Errorf("load screenshot manifest: %w", err)
	}
	ctrl.SetScreenshotConfig(cfg)
	results := make([]ScreenshotResult, 0, len(urls))
	for i, targetURL := range urls {
		subJobID := fmt.Sprintf("%s-ss-%d", jobID, i)
		job := contracts.ScanJob{
			Version:      "1.0.0",
			JobID:        subJobID,
			EngagementID: scope.EngagementID,
			Tool:         manifest.Name,
			Tier:         manifest.Tier,
			ScopeSHA256:  strings.Repeat("0", 64),
			PinnedDNS:    pinnedDNS,
			Targets:      []string{targetURL},
		}
		stdout, runErr := ctrl.RunJob(ctx, job, scope)
		if runErr != nil {
			results = append(results, ScreenshotResult{
				URL:    redactScreenshotURL(targetURL),
				Status: "failed",
				Reason: runErr.Error(),
			})
			continue
		}
		res := processScreenshotStdout(store, subJobID, targetURL, stdout, cfg.CaptureRaw)
		results = append(results, res)
	}
	return results, nil
}

func processScreenshotStdout(store *EvidenceStore, subJobID, targetURL string, stdout []byte, captureRaw bool) ScreenshotResult {
	safeURL := redactScreenshotURL(targetURL)
	var rawOut rawContainerCapture
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(stdout))), &rawOut); err != nil {
		return ScreenshotResult{
			URL:    safeURL,
			Status: "failed",
			Reason: fmt.Sprintf("invalid capture json: %v", err),
		}
	}
	if rawOut.HTTPStatus >= 400 {
		return ScreenshotResult{
			URL:        safeURL,
			Status:     "failed",
			Reason:     fmt.Sprintf("http_%d", rawOut.HTTPStatus),
			HTTPStatus: rawOut.HTTPStatus,
		}
	}
	if rawOut.Status == "blank" {
		return ScreenshotResult{
			URL:        safeURL,
			Status:     "blank",
			Reason:     rawOut.Reason,
			HTTPStatus: rawOut.HTTPStatus,
		}
	}
	if rawOut.Status != "captured" || rawOut.RedactedPNGB64 == "" {
		reason := rawOut.Reason
		if reason == "" {
			reason = "capture_not_completed"
		}
		return ScreenshotResult{
			URL:        safeURL,
			Status:     "failed",
			Reason:     reason,
			HTTPStatus: rawOut.HTTPStatus,
		}
	}

	redBytes, err := base64.StdEncoding.DecodeString(rawOut.RedactedPNGB64)
	if err != nil {
		return ScreenshotResult{
			URL:        safeURL,
			Status:     "failed",
			Reason:     fmt.Sprintf("decode redacted png: %v", err),
			HTTPStatus: rawOut.HTTPStatus,
		}
	}
	var rawBytes []byte
	if captureRaw && rawOut.RawPNGB64 != "" {
		rawBytes, err = base64.StdEncoding.DecodeString(rawOut.RawPNGB64)
		if err != nil {
			return ScreenshotResult{
				URL:        safeURL,
				Status:     "failed",
				Reason:     fmt.Sprintf("decode raw png: %v", err),
				HTTPStatus: rawOut.HTTPStatus,
			}
		}
	}

	redPath, redSHA, err := store.SavePNG("redacted", subJobID, redBytes)
	if err != nil {
		return ScreenshotResult{
			URL:        safeURL,
			Status:     "failed",
			Reason:     fmt.Sprintf("validate redacted png: %v", err),
			HTTPStatus: rawOut.HTTPStatus,
		}
	}

	res := ScreenshotResult{
		URL:                      safeURL,
		Status:                   "captured",
		HTTPStatus:               rawOut.HTTPStatus,
		RedactedPNGPath:          redPath,
		RedactedPNGSHA256:        redSHA,
		RedactedSensitiveWarning: screenshotSensitiveWarning,
	}
	if len(rawBytes) > 0 {
		rawPath, rawSHA, err := store.SavePNG("raw", subJobID, rawBytes)
		if err != nil {
			_ = os.Remove(filepath.Join(store.cfg.RootDir, filepath.FromSlash(redPath)))
			return ScreenshotResult{
				URL:        safeURL,
				Status:     "failed",
				Reason:     fmt.Sprintf("validate raw png: %v", err),
				HTTPStatus: rawOut.HTTPStatus,
			}
		}
		res.RawPNGPath = rawPath
		res.RawPNGSHA256 = rawSHA
	}
	return res
}

func redactScreenshotURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	changed := false
	for k := range q {
		lk := strings.ToLower(k)
		switch lk {
		case "token", "key", "api_key", "apikey", "secret", "password", "auth", "jwt", "session", "code":
			q.Set(k, "[REDACTED]")
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	u.RawQuery = q.Encode()
	return u.String()
}
