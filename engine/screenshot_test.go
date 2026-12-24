package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

func makeValidTestPNG(t *testing.T, w, h int, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestEvidenceStoreHostileValidationAndSymlinkRejection(t *testing.T) {
	root := t.TempDir()
	store, err := NewEvidenceStore(EvidenceStoreConfig{RootDir: root, MaxPNGBytes: 4096})
	if err != nil {
		t.Fatalf("NewEvidenceStore: %v", err)
	}

	// 1. Valid PNG computes host SHA-256 and writes 0600 file.
	validPNG := makeValidTestPNG(t, 16, 16, color.RGBA{R: 0x11, G: 0x18, B: 0x27, A: 0xff})
	rel, sha, err := store.SavePNG("redacted", "job-1", validPNG)
	if err != nil {
		t.Fatalf("SavePNG valid: %v", err)
	}
	wantSum := sha256.Sum256(validPNG)
	if sha != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("host sha mismatch: got %s want %x", sha, wantSum)
	}
	if !strings.HasPrefix(rel, "redacted/job-1/") {
		t.Fatalf("unexpected relative path: %s", rel)
	}

	// 2. Non-PNG bytes rejected.
	if _, _, err := store.SavePNG("redacted", "job-1", []byte("<html>not a png</html>")); err == nil {
		t.Fatal("expected error for non-PNG bytes")
	}

	// 3. Oversized PNG rejected.
	oversized := append(append([]byte(nil), validPNG...), bytes.Repeat([]byte{0}, 5000)...)
	if _, _, err := store.SavePNG("redacted", "job-1", oversized); err == nil {
		t.Fatal("expected error for oversized PNG")
	}

	// 4. Path traversal job_id rejected.
	for _, badID := range []string{"", ".", "..", "../escape", "job/sub", "job\\sub"} {
		if _, _, err := store.SavePNG("redacted", badID, validPNG); err == nil {
			t.Fatalf("expected error for unsafe job_id %q", badID)
		}
	}

	// 5. Symlink directory rejected.
	if runtime.GOOS != "windows" {
		symDir := filepath.Join(root, "raw", "sym-job")
		if err := os.MkdirAll(filepath.Dir(symDir), 0o700); err != nil {
			t.Fatal(err)
		}
		target := t.TempDir()
		if err := os.Symlink(target, symDir); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		if _, _, err := store.SavePNG("raw", "sym-job", validPNG); err == nil {
			t.Fatal("expected symlink destination to be rejected")
		}
	}
}

func TestEvidenceStoreTTLDefaultsAndAutoPurgeOnStartAndCapture(t *testing.T) {
	root := t.TempDir()
	// Unset RawTTL/RedactedTTL (0) must default to 7d / 90d, NOT immediate purge.
	store, err := NewEvidenceStore(EvidenceStoreConfig{RootDir: root})
	if err != nil {
		t.Fatalf("NewEvidenceStore: %v", err)
	}
	pngBytes := makeValidTestPNG(t, 8, 8, color.RGBA{R: 1, G: 2, B: 3, A: 255})
	rawRel, _, err := store.SavePNG("raw", "old-job", pngBytes)
	if err != nil {
		t.Fatal(err)
	}
	redRel, _, err := store.SavePNG("redacted", "old-job", pngBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Verify fresh files are NOT purged immediately when TTL == 0 (defaults to 7d/90d).
	now := time.Now().UTC()
	if removed, err := store.PurgeExpired(now); err != nil || removed != 0 {
		t.Fatalf("unset TTL must default to 7d/90d, not purge fresh files: removed=%d err=%v", removed, err)
	}

	// Age raw file by 8 days (>7d) and redacted file by 10 days (<90d).
	rawFull := filepath.Join(root, filepath.FromSlash(rawRel))
	redFull := filepath.Join(root, filepath.FromSlash(redRel))
	_ = os.Chtimes(rawFull, now.Add(-8*24*time.Hour), now.Add(-8*24*time.Hour))
	_ = os.Chtimes(redFull, now.Add(-10*24*time.Hour), now.Add(-10*24*time.Hour))

	// JobController.Start must purge the 8-day-old raw PNG while keeping the 10-day-old redacted PNG.
	ctrl := NewJobController(&mockSandbox{}, &mockRunner{}, NewManifestLoader("../tools"), 18080)
	ctrl.SetEvidenceStore(store)
	ctrl.nowFn = func() time.Time { return now }
	if err := ctrl.Start(context.Background()); err != nil {
		t.Fatalf("ctrl.Start: %v", err)
	}
	if _, err := os.Stat(rawFull); !os.IsNotExist(err) {
		t.Fatalf("expected 8d raw PNG to be purged at Start, stat err=%v", err)
	}
	if _, err := os.Stat(redFull); err != nil {
		t.Fatalf("expected 10d redacted PNG to remain (<90d), stat err=%v", err)
	}

	// Age redacted file by 91 days (>90d) and confirm CaptureScreenshots purges it too.
	_ = os.Chtimes(redFull, now.Add(-91*24*time.Hour), now.Add(-91*24*time.Hour))
	if _, err := CaptureScreenshots(context.Background(), ctrl, NewManifestLoader("../tools"), store, "empty", testScope(false), nil, nil, ScreenshotConfig{}); err != nil {
		t.Fatalf("CaptureScreenshots empty: %v", err)
	}
	if _, err := os.Stat(redFull); !os.IsNotExist(err) {
		t.Fatalf("expected 91d redacted PNG to be purged at CaptureScreenshots, stat err=%v", err)
	}
}

func TestCaptureScreenshotsOptInRawFalseCapturesAndIsolationFromFindings(t *testing.T) {
	loader := NewManifestLoader("../tools")
	m, err := loader.Load("screenshot")
	if err != nil {
		t.Fatalf("load screenshot manifest: %v", err)
	}
	validPNG := makeValidTestPNG(t, 12, 12, color.RGBA{R: 0x11, G: 0x18, B: 0x27, A: 0xff})
	validB64 := base64.StdEncoding.EncodeToString(validPNG)

	t.Run("default_no_raw_and_false_403_blank_marked_failed", func(t *testing.T) {
		store, err := NewEvidenceStore(EvidenceStoreConfig{RootDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		payloads := [][]byte{
			mustJSONBytes(t, map[string]any{"url": "https://example.com/ok", "status": "captured", "http_status": 200, "redacted_png_b64": validB64, "raw_png_b64": validB64}),
			mustJSONBytes(t, map[string]any{"url": "https://example.com/blocked", "status": "captured", "http_status": 403, "redacted_png_b64": validB64}),
			mustJSONBytes(t, map[string]any{"url": "https://example.com/empty", "status": "blank", "http_status": 200, "reason": "uniform_blank_image"}),
		}
		idx := 0
		runner := &mockRunner{waitResult: ContainerResult{ExitCode: 0}}
		// Use a tiny wrapper runner that returns successive stdout payloads.
		seqRunner := &seqCaptureRunner{mockRunner: runner, payloads: payloads, idx: &idx}
		ctrl := NewJobController(&mockSandbox{}, seqRunner, loader, 18080)
		ctrl.inspectImageID = func(_ context.Context, _ string) (string, error) { return m.ImageDigest + "\n", nil }
		_ = ctrl.SetProxyTrafficMonitor(&fakeProxyTrafficMonitor{})
		_ = ctrl.SetProxyCACertPEM(testProxyCACertPEM(t))
		if err := ctrl.Start(context.Background()); err != nil {
			t.Fatal(err)
		}

		res, err := CaptureScreenshots(
			context.Background(), ctrl, loader, store, "ss-job",
			testScreenshotScope(), map[string][]string{"example.com": {"93.184.216.34"}},
			[]string{"https://example.com/ok", "https://example.com/blocked", "https://example.com/empty"},
			ScreenshotConfig{}, // CaptureRaw: false by default
		)
		if err != nil {
			t.Fatalf("CaptureScreenshots: %v", err)
		}
		if len(res) != 3 {
			t.Fatalf("expected 3 results, got %d", len(res))
		}
		if res[0].Status != "captured" || res[0].RedactedPNGPath == "" || res[0].RawPNGPath != "" || res[0].RedactedSensitiveWarning == "" {
			t.Fatalf("unexpected captured result (raw must be off by default): %+v", res[0])
		}
		if res[1].Status != "failed" || res[1].HTTPStatus != 403 || res[1].RedactedPNGPath != "" {
			t.Fatalf("403 block page must be marked failed with no PNG: %+v", res[1])
		}
		if res[2].Status != "blank" || res[2].RedactedPNGPath != "" {
			t.Fatalf("blank page must be marked blank with no PNG: %+v", res[2])
		}
	})

	t.Run("screenshots_never_alter_correlated_finding", func(t *testing.T) {
		prior := contracts.CorrelatedFinding{
			Version:             "1.0.0",
			FindingID:           "finding-web-1",
			Fingerprint:         strings.Repeat("a", 64),
			Sources:             []string{"zap"},
			CorroborationCount:  1,
			VerificationStatus:  "none",
			ReviewStatus:        "pending",
			Confidence:          0.60,
			Severity:            "low",
			CheckID:             "zap:10021",
			CWE:                 []string{"CWE-693"},
			OWASP:               []string{"A05:2021"},
			RawEvidenceRef:      "ev-zap-raw",
			RedactedEvidenceRef: "ev-zap-red",
		}
		after, err := CorrelateFindings(nil, nil, []contracts.CorrelatedFinding{prior})
		if err != nil {
			t.Fatal(err)
		}
		if after[0].CorroborationCount != 1 || after[0].Confidence != 0.60 || after[0].RawEvidenceRef != "ev-zap-raw" || after[0].RedactedEvidenceRef != "ev-zap-red" {
			t.Fatalf("finding altered: %+v", after[0])
		}
	})

	t.Run("vapt_guards_raw_env_subjob_limit_atomic_cleanup_and_url_redaction", func(t *testing.T) {
		store, err := NewEvidenceStore(EvidenceStoreConfig{RootDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		// 1. VAPT-WI8-003: overlong jobID fails up front before RunJob.
		ctrl := NewJobController(&mockSandbox{}, &mockRunner{}, loader, 18080)
		if _, err := CaptureScreenshots(context.Background(), ctrl, loader, store, strings.Repeat("a", 30), testScreenshotScope(), nil, []string{"https://example.com/"}, ScreenshotConfig{}); err == nil {
			t.Fatal("expected error for overlong subJobID")
		}

		// 2. VAPT-WI8-001: CaptureRaw/TimeoutMS/MaxBytes forwarded via env.
		runner := &mockRunner{
			waitResult:  ContainerResult{ExitCode: 0},
			captureData: mustJSONBytes(t, map[string]any{"url": "https://example.com/?token=secret123", "status": "captured", "http_status": 200, "redacted_png_b64": validB64, "raw_png_b64": validB64}),
		}
		ctrl2 := NewJobController(&mockSandbox{}, runner, loader, 18080)
		ctrl2.inspectImageID = func(_ context.Context, _ string) (string, error) { return m.ImageDigest + "\n", nil }
		_ = ctrl2.SetProxyTrafficMonitor(&fakeProxyTrafficMonitor{})
		_ = ctrl2.SetProxyCACertPEM(testProxyCACertPEM(t))
		if err := ctrl2.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		res, err := CaptureScreenshots(context.Background(), ctrl2, loader, store, "ss-raw", testScreenshotScope(), nil, []string{"https://example.com/?token=secret123"}, ScreenshotConfig{CaptureRaw: true, TimeoutMS: 9000, MaxBytes: 123456})
		if err != nil {
			t.Fatalf("CaptureScreenshots raw: %v", err)
		}
		if runner.createSpec.Env["ORIONWEAVE_CAPTURE_RAW"] != "1" || runner.createSpec.Env["ORIONWEAVE_CAPTURE_TIMEOUT_MS"] != "9000" || runner.createSpec.Env["ORIONWEAVE_CAPTURE_MAX_BYTES"] != "123456" {
			t.Fatalf("screenshot env options not forwarded: %+v", runner.createSpec.Env)
		}
		if res[0].Status != "captured" || res[0].RawPNGPath == "" || strings.Contains(res[0].URL, "secret123") {
			t.Fatalf("expected raw PNG saved and URL redacted, got %+v", res[0])
		}

		// 3. VAPT-WI8-004: bad raw PNG removes just-written redacted PNG.
		badRawOut := mustJSONBytes(t, map[string]any{"url": "https://example.com/", "status": "captured", "http_status": 200, "redacted_png_b64": validB64, "raw_png_b64": base64.StdEncoding.EncodeToString([]byte("not-png"))})
		badRes := processScreenshotStdout(store, "ss-atomic", "https://example.com/", badRawOut, true)
		if badRes.Status != "failed" || badRes.RedactedPNGPath != "" {
			t.Fatalf("expected failed status and empty RedactedPNGPath, got %+v", badRes)
		}
		if entries, _ := os.ReadDir(filepath.Join(store.cfg.RootDir, "redacted", "ss-atomic")); len(entries) != 0 {
			t.Fatalf("expected partial redacted PNG removed on raw failure, got %d files", len(entries))
		}
	})
}

type seqCaptureRunner struct {
	*mockRunner
	payloads [][]byte
	idx      *int
}

func (s *seqCaptureRunner) CaptureStdout(ctx context.Context, id string, maxBytes int64) ([]byte, bool, error) {
	i := *s.idx
	*s.idx++
	if i < len(s.payloads) {
		return s.payloads[i], false, nil
	}
	return nil, false, nil
}

func testScreenshotScope() contracts.ScopeRecord {
	now := time.Now().UTC()
	s := testScope(false)
	s.TiersAllowed = []contracts.Tier{contracts.TierSafeActive}
	s.InScope.Hosts = []string{"example.com"}
	s.InScope.Ports = []int{80, 443, 8080}
	s.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	s.Limits.Window.End = now.Add(10 * time.Minute).Format(time.RFC3339)
	return s
}

func mustJSONBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
