package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestTokenBucketRateAndBurst(t *testing.T) {
	// 10 KB/s with default burst 2*rate = 20 KB.
	lim := New(10000)
	if lim.Burst() != 20000 {
		t.Fatalf("default burst=%d want 20000", lim.Burst())
	}
	// First burst is free.
	start := time.Now()
	if err := lim.Wait(context.Background(), 20000); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("burst should be immediate, took %v", time.Since(start))
	}
	// Next 10 KB must wait ~1 second.
	start = time.Now()
	if err := lim.Wait(context.Background(), 10000); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 700*time.Millisecond {
		t.Fatalf("sustained wait too fast: %v", elapsed)
	}
}

func TestCustomBurst(t *testing.T) {
	lim := NewWithBurst(10000, 4096)
	if lim.Burst() != 4096 {
		t.Fatalf("burst=%d", lim.Burst())
	}
	start := time.Now()
	if err := lim.Wait(context.Background(), 4096); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("burst should be immediate: %v", time.Since(start))
	}
}

func TestNilLimiterUnlimited(t *testing.T) {
	lim := New(0)
	if lim != nil {
		t.Fatal("zero rate should return nil limiter")
	}
	var l *Limiter
	if err := l.Wait(context.Background(), 1<<30); err != nil {
		t.Fatal(err)
	}
	if l.Rate() != 0 || l.Burst() != 0 {
		t.Fatal("nil limiter metrics should be zero")
	}
}

func TestWaitContextCancel(t *testing.T) {
	lim := New(1000)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_ = lim.Wait(context.Background(), 2000) // consume burst
	if err := lim.Wait(ctx, 100000); err == nil {
		t.Fatal("expected context error")
	}
}
