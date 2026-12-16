package engine

import (
	"fmt"
	"sort"
	"time"
)

// checkSlidingWindow verifies that no rolling interval of length `window`
// contains more than `maxCount` request timestamps. Uses a two-pointer scan
// over sorted timestamps so bursts straddling wall-clock second boundaries
// are always caught.
func checkSlidingWindow(timestamps []time.Time, window time.Duration, maxCount int) error {
	if window <= 0 {
		return fmt.Errorf("sliding window duration must be positive, got %v", window)
	}
	if maxCount < 0 {
		return fmt.Errorf("sliding window maxCount must be non-negative, got %d", maxCount)
	}
	if len(timestamps) == 0 {
		return nil
	}
	if maxCount == 0 {
		return fmt.Errorf("observed %d requests when maxCount is 0", len(timestamps))
	}

	sorted := make([]time.Time, len(timestamps))
	copy(sorted, timestamps)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Before(sorted[j]) })

	left := 0
	for right := 0; right < len(sorted); right++ {
		for left < right && sorted[right].Sub(sorted[left]) >= window {
			left++
		}
		if count := right - left + 1; count > maxCount {
			return fmt.Errorf("sliding window violation: %d requests within %v (limit %d) between %s and %s",
				count, window, maxCount,
				sorted[left].UTC().Format(time.RFC3339Nano),
				sorted[right].UTC().Format(time.RFC3339Nano))
		}
	}
	return nil
}
