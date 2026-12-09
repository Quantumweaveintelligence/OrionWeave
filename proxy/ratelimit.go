package proxy

import (
	"context"
	"errors"
	"sync"
	"time"
)

var (
	ErrQueueFull       = errors.New("rate limiter queue depth exceeded")
	ErrMaxWaitExceeded = errors.New("rate limiter max wait exceeded")
	ErrAborted         = errors.New("job aborted")
)

// DelayRateLimiter enforces a shared RPS budget by delaying requests,
// bounded by maxQueueDepth and maxWait so slow targets cannot exhaust memory.
type DelayRateLimiter struct {
	interval      time.Duration
	maxQueueDepth int
	maxWait       time.Duration

	mu       sync.Mutex
	nextSlot time.Time
	queued   int
	aborted  bool
	abortCh  chan struct{}
}

// NewDelayRateLimiter constructs a bounded delay-based rate limiter.
func NewDelayRateLimiter(maxRPS float64, maxQueueDepth int, maxWait time.Duration) *DelayRateLimiter {
	if maxRPS <= 0 {
		maxRPS = 1
	}
	if maxQueueDepth <= 0 {
		maxQueueDepth = 100
	}
	if maxWait <= 0 {
		maxWait = 5 * time.Second
	}
	interval := time.Duration(float64(time.Second) / maxRPS)
	return &DelayRateLimiter{
		interval:      interval,
		maxQueueDepth: maxQueueDepth,
		maxWait:       maxWait,
		abortCh:       make(chan struct{}),
	}
}

// Wait reserves the next rate slot or returns ErrQueueFull / ErrMaxWaitExceeded / ErrAborted.
func (r *DelayRateLimiter) Wait(ctx context.Context) error {
	r.mu.Lock()
	if r.aborted {
		r.mu.Unlock()
		return ErrAborted
	}
	if r.queued >= r.maxQueueDepth {
		r.mu.Unlock()
		return ErrQueueFull
	}

	now := time.Now()
	slot := now
	if r.nextSlot.After(now) {
		slot = r.nextSlot
	}
	wait := slot.Sub(now)
	if wait > r.maxWait {
		r.mu.Unlock()
		return ErrMaxWaitExceeded
	}
	r.nextSlot = slot.Add(r.interval)
	r.queued++
	abortCh := r.abortCh
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		r.queued--
		r.mu.Unlock()
	}()

	if wait <= 0 {
		return nil
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-abortCh:
		return ErrAborted
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Abort immediately cancels all queued waiters.
func (r *DelayRateLimiter) Abort() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.aborted {
		r.aborted = true
		close(r.abortCh)
	}
}
