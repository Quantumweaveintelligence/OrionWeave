package proxy

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

var (
	ErrQueueFull       = errors.New("rate limiter queue depth exceeded")
	ErrTargetLimit     = errors.New("rate limiter target bucket limit exceeded")
	ErrMaxWaitExceeded = errors.New("rate limiter max wait exceeded")
	ErrAborted         = errors.New("job aborted")
)

// DelayRateLimiter preserves the single-key API used by passthrough tunnels.
type DelayRateLimiter struct {
	targets *TargetRateLimiter
}

// TargetRateLimiter applies an independent burst-one token bucket to each key.
// Queue depth and target-bucket count are bounded for the lifetime of a job.
type TargetRateLimiter struct {
	rate          float64
	maxQueueDepth int
	maxTargets    int
	maxWait       time.Duration

	mu      sync.Mutex
	buckets map[string]*rateBucket
	queued  int
	aborted bool
	abortCh chan struct{}
}

type rateBucket struct {
	tokens     float64
	lastRefill time.Time
	refs       int
}

const maxRateLimitTargets = 4096

// NewTargetRateLimiter creates a per-target token bucket with burst capacity 1.
func NewTargetRateLimiter(maxRPS float64, maxQueueDepth int, maxWait time.Duration) *TargetRateLimiter {
	if maxRPS <= 0 {
		maxRPS = 1
	}
	if maxQueueDepth <= 0 {
		maxQueueDepth = 100
	}
	if maxWait <= 0 {
		maxWait = 5 * time.Second
	}
	maxTargets := maxQueueDepth * 16
	if maxTargets < 256 {
		maxTargets = 256
	}
	if maxTargets > maxRateLimitTargets {
		maxTargets = maxRateLimitTargets
	}
	return &TargetRateLimiter{
		rate:          maxRPS,
		maxQueueDepth: maxQueueDepth,
		maxTargets:    maxTargets,
		maxWait:       maxWait,
		buckets:       make(map[string]*rateBucket),
		abortCh:       make(chan struct{}),
	}
}

// NewDelayRateLimiter constructs a single-key limiter for existing callers.
func NewDelayRateLimiter(maxRPS float64, maxQueueDepth int, maxWait time.Duration) *DelayRateLimiter {
	return &DelayRateLimiter{targets: NewTargetRateLimiter(maxRPS, maxQueueDepth, maxWait)}
}

// Wait consumes a token for key or returns ErrQueueFull / ErrMaxWaitExceeded / ErrAborted.
func (r *TargetRateLimiter) Wait(ctx context.Context, key string) error {
	if key == "" {
		return errors.New("empty rate-limit target key")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	r.mu.Lock()
	if r.aborted {
		r.mu.Unlock()
		return ErrAborted
	}
	bucket := r.buckets[key]
	if bucket == nil {
		r.pruneIdleBucketsLocked(time.Now())
		if len(r.buckets) >= r.maxTargets {
			r.mu.Unlock()
			return ErrTargetLimit
		}
		bucket = &rateBucket{tokens: 1, lastRefill: time.Now()}
		r.buckets[key] = bucket
	}
	bucket.refs++
	r.mu.Unlock()

	queued := false
	var queueStart time.Time
	defer func() {
		r.mu.Lock()
		bucket.refs--
		if queued {
			r.queued--
		}
		r.mu.Unlock()
	}()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.mu.Lock()
		if r.aborted {
			r.mu.Unlock()
			return ErrAborted
		}
		now := time.Now()
		if queued && now.Sub(queueStart) > r.maxWait {
			r.mu.Unlock()
			return ErrMaxWaitExceeded
		}
		refillBucket(bucket, now, r.rate)
		if bucket.tokens >= 1 {
			bucket.tokens--
			r.mu.Unlock()
			return nil
		}
		if !queued {
			if r.queued >= r.maxQueueDepth {
				r.mu.Unlock()
				return ErrQueueFull
			}
			r.queued++
			queued = true
			queueStart = now
		}
		wait := time.Duration(math.Ceil((1 - bucket.tokens) / r.rate * float64(time.Second)))
		// Keep ten percent headroom (at least 10ms) between dispatches. The
		// limiter runs before network transmission, so this absorbs timer,
		// scheduler, and local transport jitter measured at the target fixture.
		guard := time.Duration(float64(time.Second) / r.rate / 10)
		if guard < 10*time.Millisecond {
			guard = 10 * time.Millisecond
		}
		wait += guard
		if wait > r.maxWait || now.Sub(queueStart)+wait > r.maxWait {
			r.mu.Unlock()
			return ErrMaxWaitExceeded
		}
		abortCh := r.abortCh
		r.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
			// Refill and consume under the lock again. A delayed waiter never
			// carries a reserved token forward and cannot create a catch-up burst.
		case <-abortCh:
			stopAndDrain(timer)
			return ErrAborted
		case <-ctx.Done():
			stopAndDrain(timer)
			return ctx.Err()
		}
	}
}

func stopAndDrain(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func refillBucket(bucket *rateBucket, now time.Time, rate float64) {
	if now.After(bucket.lastRefill) {
		bucket.tokens += now.Sub(bucket.lastRefill).Seconds() * rate
		if bucket.tokens > 1 {
			bucket.tokens = 1
		}
		bucket.lastRefill = now
	}
}

func (r *TargetRateLimiter) pruneIdleBucketsLocked(now time.Time) {
	for key, bucket := range r.buckets {
		if bucket.refs != 0 {
			continue
		}
		refillBucket(bucket, now, r.rate)
		if bucket.tokens >= 1 {
			delete(r.buckets, key)
		}
	}
}

// Wait consumes a token from the compatibility single-key limiter.
func (r *DelayRateLimiter) Wait(ctx context.Context) error {
	return r.targets.Wait(ctx, "shared")
}

// Abort immediately cancels all queued waiters.
func (r *DelayRateLimiter) Abort() {
	r.targets.Abort()
}

// Abort immediately cancels all queued per-target waiters.
func (r *TargetRateLimiter) Abort() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.aborted {
		r.aborted = true
		close(r.abortCh)
	}
}
