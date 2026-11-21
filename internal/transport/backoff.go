package transport

import (
	"math/rand/v2"
	"time"
)

const (
	jitterSpread = 0.4 // ±20%
	jitterFloor  = 1 - jitterSpread/2
)

// backoff is an exponential delay sequence min, 2·min, … capped at max.
// It is not safe for concurrent use; each reconnect loop owns one.
type backoff struct {
	min, max, cur time.Duration
	jitter        func(time.Duration) time.Duration
}

func newBackoff(min, max time.Duration, jitter func(time.Duration) time.Duration) *backoff {
	return &backoff{min: min, max: max, jitter: jitter}
}

// Next returns the next delay.
func (b *backoff) Next() time.Duration {
	if b.cur == 0 {
		b.cur = b.min
	} else {
		b.cur = min(b.cur*2, b.max)
	}
	return b.jitter(b.cur)
}

// Reset restarts the sequence at min.
func (b *backoff) Reset() { b.cur = 0 }

// defaultJitter spreads d by ±20% so peers do not redial in lockstep.
func defaultJitter(d time.Duration) time.Duration {
	f := jitterFloor + jitterSpread*rand.Float64() // #nosec G404 -- timing jitter, not security-relevant
	return time.Duration(float64(d) * f)
}
