// Package cache stores definite upstream lookup answers and rejects transient
// failures so temporary network or 5xx errors are never persisted as permanent
// misses (BOMHort #481, #489).
package cache

import (
	"sync"
	"time"
)

// NegativeReason records why an upstream source returned a definite miss.
type NegativeReason string

const (
	ReasonNone         NegativeReason = ""
	ReasonNotPublished NegativeReason = "not_published"
	ReasonNoMetadata   NegativeReason = "no_upstream_metadata"
)

// Entry holds a cached value or a definite negative answer.
type Entry[T any] struct {
	Value     T
	Found     bool
	Negative  NegativeReason
	FetchedAt time.Time
}

// Store is an in-memory TTL cache that only stores definite outcomes:
// either a positive value (Found=true) or an explicit negative reason
// (e.g. HTTP 404 -> ReasonNotPublished). Transient errors (timeouts, 429, 5xx,
// offline) are not stored so subsequent runs retry cleanly.
type Store[T any] struct {
	mu      sync.RWMutex
	ttl     time.Duration
	now     func() time.Time
	entries map[string]Entry[T]
	hits    int
	misses  int
}

// New creates a Store with the given TTL. A zero or negative TTL disables expiry.
func New[T any](ttl time.Duration) *Store[T] {
	return &Store[T]{
		ttl:     ttl,
		now:     time.Now,
		entries: make(map[string]Entry[T]),
	}
}

// Load returns a cached entry if present and unexpired.
func (s *Store[T]) Load(key string) (Entry[T], bool) {
	s.mu.RLock()
	e, ok := s.entries[key]
	now := s.now()
	s.mu.RUnlock()

	if !ok {
		s.mu.Lock()
		s.misses++
		s.mu.Unlock()
		return Entry[T]{}, false
	}
	if s.ttl > 0 && now.Sub(e.FetchedAt) > s.ttl {
		s.mu.Lock()
		delete(s.entries, key)
		s.misses++
		s.mu.Unlock()
		return Entry[T]{}, false
	}
	s.mu.Lock()
	s.hits++
	s.mu.Unlock()
	return e, true
}

// StoreValue caches a positive lookup outcome.
func (s *Store[T]) StoreValue(key string, val T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = Entry[T]{
		Value:     val,
		Found:     true,
		FetchedAt: s.now(),
	}
}

// StoreNegative caches a definite negative outcome. If reason is empty
// (representing a transient failure rather than a definitive upstream miss),
// StoreNegative is a no-op.
func (s *Store[T]) StoreNegative(key string, reason NegativeReason) {
	if reason == ReasonNone {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = Entry[T]{
		Found:     false,
		Negative:  reason,
		FetchedAt: s.now(),
	}
}

// Stats returns the cumulative cache hit, miss, and stored entry counts.
func (s *Store[T]) Stats() (hits, misses, size int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hits, s.misses, len(s.entries)
}
