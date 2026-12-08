// Package semver computes version lag between an installed package version and
// the latest stable upstream release, following BOMHort #509:
//
//   - Distance encoding matches ClickHouse UInt8: 0=current, 1=patch, 2=minor,
//     3=major, 255=unknown.
//   - Go pseudo-versions (v0.0.0-yyyymmddhhmmss-abcdefabcdef) and non-semver
//     strings yield DistanceUnknown (255) rather than a guess.
//   - Pre-releases are ignored when selecting the latest upstream release so a
//     published RC/alpha never marks a current stable version as outdated.
package semver

import (
	"regexp"
	"strconv"
	"strings"
)

// Distance represents the UInt8 lag classification proposed in BOMHort #509.
type Distance uint8

const (
	DistanceCurrent Distance = 0
	DistancePatch   Distance = 1
	DistanceMinor   Distance = 2
	DistanceMajor   Distance = 3
	DistanceUnknown Distance = 255
)

func (d Distance) String() string {
	switch d {
	case DistanceCurrent:
		return "current"
	case DistancePatch:
		return "patch"
	case DistanceMinor:
		return "minor"
	case DistanceMajor:
		return "major"
	default:
		return "unknown"
	}
}

// goPseudoVersion matches Go module pseudo-versions such as
// v0.0.0-20240101120000-abcdef123456 or v1.2.4-0.20240101120000-abcdef123456.
var goPseudoVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+-(?:0\.|\d+-)?\d{14}-[0-9a-f]{12,}$`)

// Version is a parsed SemVer 2.0 coordinate.
type Version struct {
	Major      uint64
	Minor      uint64
	Patch      uint64
	Prerelease string
}

// IsPrerelease reports whether v has a pre-release tag (e.g. "-rc.1").
func (v Version) IsPrerelease() bool {
	return v.Prerelease != ""
}

// IsGoPseudo reports whether raw is a Go module pseudo-version.
func IsGoPseudo(raw string) bool {
	return goPseudoVersion.MatchString(strings.TrimSpace(raw))
}

// Parse parses a SemVer version ("1.2.3", "v1.2.3", "1.2.3-rc.1+build").
// Go pseudo-versions return ok=false so callers classify them as unknown.
func Parse(raw string) (Version, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || IsGoPseudo(s) {
		return Version{}, false
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var pre string
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre = s[i+1:]
		if pre == "" {
			return Version{}, false
		}
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	maj, err1 := strconv.ParseUint(parts[0], 10, 64)
	min, err2 := strconv.ParseUint(parts[1], 10, 64)
	pat, err3 := strconv.ParseUint(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return Version{}, false
	}
	return Version{Major: maj, Minor: min, Patch: pat, Prerelease: pre}, true
}

// Compare orders two parsed SemVer versions (-1, 0, +1).
func Compare(a, b Version) int {
	if a.Major != b.Major {
		return cmpUint(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpUint(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpUint(a.Patch, b.Patch)
	}
	switch {
	case a.Prerelease == "" && b.Prerelease == "":
		return 0
	case a.Prerelease == "":
		return 1
	case b.Prerelease == "":
		return -1
	default:
		return comparePrerelease(a.Prerelease, b.Prerelease)
	}
}

// ComputeDistance compares installed against latestStable and returns the
// BOMHort #509 distance bucket. If latestStable is a pre-release or either
// version fails SemVer parsing, it avoids guessing properly.
func ComputeDistance(installed, latestStable string) Distance {
	cur, ok1 := Parse(installed)
	lat, ok2 := Parse(latestStable)
	if !ok1 || !ok2 {
		return DistanceUnknown
	}
	if lat.IsPrerelease() {
		return DistanceUnknown
	}
	if Compare(cur, lat) >= 0 {
		return DistanceCurrent
	}
	if lat.Major > cur.Major {
		return DistanceMajor
	}
	if lat.Minor > cur.Minor {
		return DistanceMinor
	}
	if lat.Patch > cur.Patch {
		return DistancePatch
	}
	// cur is a pre-release of the same X.Y.Z as lat (e.g. 1.2.0-rc.1 vs 1.2.0).
	return DistancePatch
}

// LatestStable picks the highest non-prerelease SemVer version from candidates.
func LatestStable(candidates []string) (string, bool) {
	var bestRaw string
	var bestVer Version
	found := false
	for _, raw := range candidates {
		v, ok := Parse(raw)
		if !ok || v.IsPrerelease() {
			continue
		}
		if !found || Compare(v, bestVer) > 0 {
			bestVer = v
			bestRaw = raw
			found = true
		}
	}
	return bestRaw, found
}

func comparePrerelease(a, b string) int {
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		an, aErr := strconv.ParseUint(ap[i], 10, 64)
		bn, bErr := strconv.ParseUint(bp[i], 10, 64)
		switch {
		case aErr == nil && bErr == nil:
			if an != bn {
				return cmpUint(an, bn)
			}
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			if c := strings.Compare(ap[i], bp[i]); c != 0 {
				return c
			}
		}
	}
	return cmpUint(uint64(len(ap)), uint64(len(bp)))
}

func cmpUint(a, b uint64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
