package engine

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	defaultRawTTL      = 7 * 24 * time.Hour
	defaultRedactedTTL = 90 * 24 * time.Hour
	defaultMaxPNGBytes = 5 * 1024 * 1024
	defaultMaxPNGDim   = 4096
)

var (
	pngMagic        = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	validJobIDToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

// EvidenceStoreConfig configures host-side storage and retention for screenshot PNGs.
type EvidenceStoreConfig struct {
	RootDir                string
	RawTTL                 time.Duration // 0 defaults to 7 days
	RedactedTTL            time.Duration // 0 defaults to 90 days
	ImmediatePurgeRaw      bool
	ImmediatePurgeRedacted bool
	MaxPNGBytes            int // 0 defaults to 5 MiB
	MaxWidth               int // 0 defaults to 4096
	MaxHeight              int // 0 defaults to 4096
}

// EvidenceStore validates, hashes, and persists screenshot PNG artifacts on the host.
// File mode 0600/0700 restricts OS-level reads to the engine service account and
// keeps artifacts unmounted from tool containers; user-facing admin-only access
// control must be enforced by the API/UI layer serving these files.
type EvidenceStore struct {
	cfg EvidenceStoreConfig
}

// NewEvidenceStore creates an EvidenceStore with safe retention and PNG defaults.
func NewEvidenceStore(cfg EvidenceStoreConfig) (*EvidenceStore, error) {
	if cfg.RootDir == "" {
		return nil, errors.New("evidence store root_dir is required")
	}
	if cfg.RawTTL == 0 {
		cfg.RawTTL = defaultRawTTL
	}
	if cfg.RedactedTTL == 0 {
		cfg.RedactedTTL = defaultRedactedTTL
	}
	if cfg.MaxPNGBytes <= 0 {
		cfg.MaxPNGBytes = defaultMaxPNGBytes
	}
	if cfg.MaxWidth <= 0 {
		cfg.MaxWidth = defaultMaxPNGDim
	}
	if cfg.MaxHeight <= 0 {
		cfg.MaxHeight = defaultMaxPNGDim
	}
	return &EvidenceStore{cfg: cfg}, nil
}

// ValidateSafeJobID rejects path traversal, slashes, and empty/overlong job IDs.
func ValidateSafeJobID(jobID string) error {
	if !validJobIDToken.MatchString(jobID) || jobID == "." || jobID == ".." {
		return fmt.Errorf("unsafe job_id %q", jobID)
	}
	return nil
}

// SavePNG treats data as hostile container output: validates PNG header, dimensions,
// and byte cap, rejects symlinks along the destination path, computes SHA-256 on the
// host, and writes the image with 0600 permissions.
func (s *EvidenceStore) SavePNG(kind, jobID string, data []byte) (string, string, error) {
	if kind != "raw" && kind != "redacted" {
		return "", "", fmt.Errorf("invalid evidence kind %q", kind)
	}
	if err := ValidateSafeJobID(jobID); err != nil {
		return "", "", err
	}
	if len(data) == 0 || len(data) > s.cfg.MaxPNGBytes {
		return "", "", fmt.Errorf("png byte size %d outside [1, %d]", len(data), s.cfg.MaxPNGBytes)
	}
	if !bytes.HasPrefix(data, pngMagic) {
		return "", "", errors.New("invalid png magic header")
	}
	imgCfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", "", fmt.Errorf("invalid png image: %w", err)
	}
	if imgCfg.Width <= 0 || imgCfg.Height <= 0 || imgCfg.Width > s.cfg.MaxWidth || imgCfg.Height > s.cfg.MaxHeight {
		return "", "", fmt.Errorf("png dimensions %dx%d exceed %dx%d", imgCfg.Width, imgCfg.Height, s.cfg.MaxWidth, s.cfg.MaxHeight)
	}

	sum := sha256.Sum256(data)
	hashHex := hex.EncodeToString(sum[:])

	kindDir := filepath.Join(s.cfg.RootDir, kind)
	jobDir := filepath.Join(kindDir, jobID)
	for _, dir := range []string{s.cfg.RootDir, kindDir, jobDir} {
		if err := ensureDirNoSymlink(dir); err != nil {
			return "", "", err
		}
	}

	destPath := filepath.Join(jobDir, hashHex+".png")
	if info, err := os.Lstat(destPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("refusing symlink destination %s", destPath)
		}
		if info.IsDir() {
			return "", "", fmt.Errorf("destination %s is a directory", destPath)
		}
	} else if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("lstat %s: %w", destPath, err)
	}

	if err := os.WriteFile(destPath, data, 0o600); err != nil {
		return "", "", fmt.Errorf("write png %s: %w", destPath, err)
	}
	rel := filepath.ToSlash(filepath.Join(kind, jobID, hashHex+".png"))
	return rel, hashHex, nil
}

// PurgeExpired deletes raw and redacted PNG artifacts older than their configured TTLs.
func (s *EvidenceStore) PurgeExpired(now time.Time) (int, error) {
	removed := 0
	rawRemoved, err := s.purgeKind("raw", s.cfg.RawTTL, s.cfg.ImmediatePurgeRaw, now)
	removed += rawRemoved
	if err != nil {
		return removed, err
	}
	redRemoved, err := s.purgeKind("redacted", s.cfg.RedactedTTL, s.cfg.ImmediatePurgeRedacted, now)
	removed += redRemoved
	return removed, err
}

func (s *EvidenceStore) purgeKind(kind string, ttl time.Duration, immediate bool, now time.Time) (int, error) {
	kindDir := filepath.Join(s.cfg.RootDir, kind)
	info, err := os.Lstat(kindDir)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("refusing symlink evidence dir %s", kindDir)
	}

	jobEntries, err := os.ReadDir(kindDir)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, je := range jobEntries {
		if je.Type()&os.ModeSymlink != 0 || !je.IsDir() {
			continue
		}
		jobDir := filepath.Join(kindDir, je.Name())
		files, err := os.ReadDir(jobDir)
		if err != nil {
			return removed, err
		}
		for _, f := range files {
			if f.Type()&os.ModeSymlink != 0 || f.IsDir() {
				continue
			}
			fp := filepath.Join(jobDir, f.Name())
			fi, err := os.Lstat(fp)
			if err != nil {
				return removed, err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if immediate || now.Sub(fi.ModTime()) >= ttl {
				if err := os.Remove(fp); err != nil && !os.IsNotExist(err) {
					return removed, err
				}
				removed++
			}
		}
		if remaining, err := os.ReadDir(jobDir); err == nil && len(remaining) == 0 {
			_ = os.Remove(jobDir)
		}
	}
	return removed, nil
}

func ensureDirNoSymlink(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink directory %s", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("expected directory at %s", dir)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("lstat %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	return nil
}
