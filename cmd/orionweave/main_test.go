package main

import (
	"context"
	"errors"
	"testing"
)

type spyReaper struct {
	called int
	swept  []string
	err    error
}

func (s *spyReaper) ReapWithRetry(_ context.Context) ([]string, error) {
	s.called++
	return s.swept, s.err
}

func TestStartupCallsReapWithRetry(t *testing.T) {
	spy := &spyReaper{swept: []string{"ow-orphan-1"}}
	if err := runStartup(context.Background(), spy); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if spy.called != 1 {
		t.Fatalf("ReapWithRetry called %d times, want 1", spy.called)
	}
}

func TestStartupReturnsReapWithRetryError(t *testing.T) {
	sentinel := errors.New("reap failed after 3 attempts")
	spy := &spyReaper{err: sentinel}
	err := runStartup(context.Background(), spy)
	if err == nil {
		t.Fatal("expected error from runStartup")
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected error wrapping %v, got %v", sentinel, err)
	}
	if spy.called != 1 {
		t.Fatalf("ReapWithRetry called %d times, want 1", spy.called)
	}
}
