package cache

import (
	"testing"
	"time"
)

func TestDefiniteOnlyCaching(t *testing.T) {
	s := New[string](time.Hour)

	// Transient failures carry ReasonNone and must never poison the cache (#481).
	s.StoreNegative("npm:lodash@4.17.21", ReasonNone)
	if _, ok := s.Load("npm:lodash@4.17.21"); ok {
		t.Fatal("transient failure with empty reason was cached")
	}

	// Definite 404 is cached as a negative entry.
	s.StoreNegative("npm:nonexistent@0.0.1", ReasonNotPublished)
	entry, ok := s.Load("npm:nonexistent@0.0.1")
	if !ok || entry.Found || entry.Negative != ReasonNotPublished {
		t.Fatalf("negative entry = %+v, ok=%v", entry, ok)
	}

	// Positive lookup is cached and returned.
	s.StoreValue("npm:lodash@4.17.21", "MIT")
	entry, ok = s.Load("npm:lodash@4.17.21")
	if !ok || !entry.Found || entry.Value != "MIT" {
		t.Fatalf("positive entry = %+v, ok=%v", entry, ok)
	}
}

func TestTTLExpiration(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	s := New[int](10 * time.Minute)
	s.now = func() time.Time { return now }

	s.StoreValue("k", 42)
	now = now.Add(11 * time.Minute)
	if _, ok := s.Load("k"); ok {
		t.Fatal("expired entry remained live")
	}
}
