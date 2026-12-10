//go:build linux

package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFlockSingleJobGateAndStaleReap(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "orionweave.job.lock")

	l1, err := AcquireJobLock(lockPath, "job-1")
	if err != nil {
		t.Fatalf("first AcquireJobLock: %v", err)
	}

	// Second concurrent job must fail immediately.
	if _, err := AcquireJobLock(lockPath, "job-2"); err == nil {
		_ = l1.Release()
		t.Fatal("expected second AcquireJobLock to fail while lock held")
	}

	// Reaper must NOT remove an actively held lock.
	reaped, err := ReapStaleLock(lockPath, false)
	if err != nil || reaped {
		_ = l1.Release()
		t.Fatalf("expected active lock not to be reaped, got reaped=%v err=%v", reaped, err)
	}

	if err := l1.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}

	// Simulate a stale lock file left after crash (no process holding flock).
	if err := os.WriteFile(lockPath, []byte("crashed-job\n"), 0o600); err != nil {
		t.Fatalf("write stale lock: %v", err)
	}
	reapedDry, err := ReapStaleLock(lockPath, true)
	if err != nil || !reapedDry {
		t.Fatalf("expected dryRun stale lock detection, got reaped=%v err=%v", reapedDry, err)
	}
	if _, err := os.Stat(lockPath); os.IsNotExist(err) {
		t.Fatal("dryRun must not delete stale lock")
	}

	reapedReal, err := ReapStaleLock(lockPath, false)
	if err != nil || !reapedReal {
		t.Fatalf("expected stale lock reap, got reaped=%v err=%v", reapedReal, err)
	}
	// Inode stays on disk (never unlinked), contents truncated so no stale job ID remains.
	b, err := os.ReadFile(lockPath)
	if err != nil || len(b) != 0 {
		t.Fatalf("expected truncated lock file, got len=%d err=%v", len(b), err)
	}
	// A subsequent job can still acquire the persistent lock inode cleanly, while a concurrent racer fails.
	l2, err := AcquireJobLock(lockPath, "job-after-reap")
	if err != nil {
		t.Fatalf("AcquireJobLock after reap: %v", err)
	}
	if _, err := AcquireJobLock(lockPath, "job-racer"); err == nil {
		_ = l2.Release()
		t.Fatal("expected concurrent racer AcquireJobLock to fail")
	}
	_ = l2.Release()
}
