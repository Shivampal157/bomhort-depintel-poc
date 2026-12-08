package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Bucket is a standard token-bucket rate limiter using only the Go stdlib.
type Bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

// NewBucket creates a limiter allowing rate requests/sec with an initial burst.
func NewBucket(rate float64, burst int) *Bucket {
	b := float64(burst)
	if b < 1 {
		b = 1
	}
	return &Bucket{
		rate:   rate,
		burst:  b,
		tokens: b,
		last:   time.Now(),
	}
}

// Wait blocks until one token is available or ctx is cancelled.
func (b *Bucket) Wait(ctx context.Context) error {
	if b == nil || b.rate <= 0 {
		return ctx.Err()
	}
	for {
		b.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(b.last).Seconds()
		b.last = now
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		if b.tokens >= 1.0 {
			b.tokens -= 1.0
			b.mu.Unlock()
			return nil
		}
		waitDur := time.Duration(((1.0 - b.tokens) / b.rate) * float64(time.Second))
		b.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
