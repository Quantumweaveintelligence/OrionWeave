package engine

import (
	"strings"
	"testing"
	"time"
)

func TestCheckSlidingWindow(t *testing.T) {
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	t.Run("within_limit_passes", func(t *testing.T) {
		var ts []time.Time
		for i := 0; i < 10; i++ {
			ts = append(ts, base.Add(time.Duration(i)*200*time.Millisecond))
		}
		if err := checkSlidingWindow(ts, time.Second, 5); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("wall_clock_boundary_burst_fails", func(t *testing.T) {
		// 5 requests in [0.90s, 0.98s] and 5 requests in [1.02s, 1.10s].
		// Wall-clock second bucketing sees 5 per second; a sliding 1s window sees 10.
		var ts []time.Time
		for i := 0; i < 5; i++ {
			ts = append(ts, base.Add(time.Duration(900+i*20)*time.Millisecond))
		}
		for i := 0; i < 5; i++ {
			ts = append(ts, base.Add(time.Duration(1020+i*20)*time.Millisecond))
		}
		err := checkSlidingWindow(ts, time.Second, 5)
		if err == nil || !strings.Contains(err.Error(), "6 requests within 1s (limit 5)") {
			t.Fatalf("expected 6-request sliding window violation across second boundary, got: %v", err)
		}
	})

	t.Run("exactly_one_window_apart_passes", func(t *testing.T) {
		var ts []time.Time
		for i := 0; i < 5; i++ {
			ts = append(ts, base.Add(time.Duration(i)*100*time.Millisecond))
		}
		for i := 0; i < 5; i++ {
			ts = append(ts, base.Add(time.Second+time.Duration(i)*100*time.Millisecond))
		}
		if err := checkSlidingWindow(ts, time.Second, 5); err != nil {
			t.Fatalf("expected requests exactly 1s apart to pass, got: %v", err)
		}
	})

	t.Run("unsorted_timestamps_still_caught", func(t *testing.T) {
		ts := []time.Time{
			base.Add(300 * time.Millisecond),
			base,
			base.Add(200 * time.Millisecond),
			base.Add(100 * time.Millisecond),
		}
		if err := checkSlidingWindow(ts, time.Second, 3); err == nil {
			t.Fatal("expected unsorted burst to fail sliding window check")
		}
	})
}
