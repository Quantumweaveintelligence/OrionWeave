//go:build linux

package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// JobLock enforces the single-active-job gate via kernel flock (auto-released on process exit).
type JobLock struct {
	file *os.File
	path string
}

// AcquireJobLock acquires a non-blocking exclusive flock on lockPath and writes jobID.
func AcquireJobLock(lockPath, jobID string) (*JobLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o750); err != nil {
		return nil, fmt.Errorf("mkdir lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("another job holds lock %s", lockPath)
		}
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.WriteString(jobID + "\n")
	_ = f.Sync()
	return &JobLock{file: f, path: lockPath}, nil
}

// Release unlocks and closes the lock file without unlinking the inode
// (unlinking after LOCK_UN creates an inode A/B TOCTOU race with concurrent AcquireJobLock).
func (l *JobLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

// ReapStaleLock attempts a non-blocking flock on lockPath; if unheld (stale from a crashed process),
// it clears the stale job ID (unless dryRun is true) without unlinking the inode and returns true.
func ReapStaleLock(lockPath string, dryRun bool) (bool, error) {
	if _, err := os.Stat(lockPath); os.IsNotExist(err) {
		return false, nil
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		_ = f.Close()
		return false, nil // actively held by live process
	}
	if !dryRun {
		_ = f.Truncate(0)
		_, _ = f.Seek(0, 0)
		_ = f.Sync()
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
	return true, nil
}
