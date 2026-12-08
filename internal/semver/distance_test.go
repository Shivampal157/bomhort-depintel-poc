package semver

import "testing"

func TestComputeDistance(t *testing.T) {
	cases := []struct {
		installed string
		latest    string
		want      Distance
	}{
		{"1.4.2", "1.4.2", DistanceCurrent},
		{"v1.4.2", "1.4.2", DistanceCurrent},
		{"2.0.0", "1.9.9", DistanceCurrent},
		{"1.4.1", "1.4.5", DistancePatch},
		{"1.4.0-rc.1", "1.4.0", DistancePatch},
		{"1.2.9", "1.4.0", DistanceMinor},
		{"1.9.0", "3.0.0", DistanceMajor},
		// Go pseudo-versions must never be guessed (#509).
		{"v0.0.0-20240112132812-db7319d0e0e3", "v0.1.0", DistanceUnknown},
		// Pre-releases are not treated as newer stable versions.
		{"1.4.2", "2.0.0-rc.1", DistanceUnknown},
		{"2.28-10+deb10u2", "2.36", DistanceUnknown},
	}
	for _, tc := range cases {
		if got := ComputeDistance(tc.installed, tc.latest); got != tc.want {
			t.Errorf("ComputeDistance(%q, %q) = %v (%d), want %v (%d)",
				tc.installed, tc.latest, got, got, tc.want, tc.want)
		}
	}
}

func TestLatestStableIgnoresPrereleases(t *testing.T) {
	got, ok := LatestStable([]string{"1.0.0", "1.2.0", "2.0.0-alpha.1", "1.1.9"})
	if !ok || got != "1.2.0" {
		t.Fatalf("LatestStable = %q (ok=%v), want 1.2.0", got, ok)
	}
}
