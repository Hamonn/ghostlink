package transport

import (
	"testing"
	"time"
)

func noJitter(d time.Duration) time.Duration { return d }

func TestBackoffDoublesUpToMaxAndResets(t *testing.T) {
	// Arrange
	b := newBackoff(time.Second, time.Minute, noJitter)
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}

	// Act / Assert
	for i, w := range want {
		if got := b.Next(); got != w*time.Second {
			t.Fatalf("Next() #%d = %v, want %v", i, got, w*time.Second)
		}
	}
	b.Reset()
	if got := b.Next(); got != time.Second {
		t.Fatalf("Next() after Reset = %v, want 1s", got)
	}
}

func TestDefaultJitterStaysWithinTwentyPercent(t *testing.T) {
	for range 1000 {
		got := defaultJitter(10 * time.Second)
		if got < 8*time.Second || got > 12*time.Second {
			t.Fatalf("defaultJitter(10s) = %v, want within ±20%%", got)
		}
	}
}
