// Package enrich coordinates the shared dependency-intelligence lookups across
// an SBOM document:
//   - Single batch call to deps.dev v3alpha/versionbatch for publication date
//     and SLSA/Sigstore provenance (#529).
//   - Deduplicated package-level horizon lookup for version distance (#509).
//   - Single-pass registry packument lookup serving both deprecated/yanked
//     detection (#529) and checksum verification (#516).
//   - Product/distro lifecycle lookup against endoflife.date (#510).
package enrich

import (
	"context"
	"net/http"
	"time"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/eol"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/purl"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/registry"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/sbom"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/semver"
)

// Options configures upstream endpoints, offline behavior, and policy thresholds.
type Options struct {
	DepsDevURL   string
	EOLFeedURL   string
	Offline      bool
	CooldownDays int
	HTTPClient   *http.Client
	Now          func() time.Time
}

// ComponentReport is the enriched intelligence record for one SBOM component,
// structured so fields map cleanly to BOMHort's proposed ClickHouse columns.
type ComponentReport struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`

	// #509: Outdated components & version distance
	LatestVersion        string          `json:"latest_version,omitempty"`
	VersionDistance      semver.Distance `json:"version_distance"` // 0, 1, 2, 3, or 255
	VersionDistanceLabel string          `json:"version_distance_label"`

	// #529: Publication status, cooldown age, and build provenance
	PublishedAt     *time.Time               `json:"published_at,omitempty"`
	AgeDays         *int                     `json:"age_days,omitempty"`
	CooldownFlagged bool                     `json:"cooldown_flagged,omitempty"`
	VersionStatus   registry.VersionStatus   `json:"version_status"`
	StatusMessage   string                   `json:"status_message,omitempty"`
	Provenance      registry.ProvenanceLevel `json:"provenance"`

	// #516: Checksum integrity against registry digests
	Integrity       registry.IntegrityStatus `json:"integrity"`
	IntegrityDetail string                   `json:"integrity_detail,omitempty"`

	// #510: Runtime / framework / distro EOL status
	EOL eol.Result `json:"eol"`
}

// Summary aggregates fleet/SBOM risk counts and enrichment telemetry.
type Summary struct {
	TotalComponents   int `json:"total_components"`
	OutdatedMajor     int `json:"outdated_major"`
	OutdatedMinor     int `json:"outdated_minor"`
	OutdatedPatch     int `json:"outdated_patch"`
	DeprecatedOrYank  int `json:"deprecated_or_yanked"`
	IntegrityVerified int `json:"integrity_verified"`
	IntegrityMismatch int `json:"integrity_mismatch"`
	PastEOL           int `json:"past_eol"`
	SecurityOnlyEOL   int `json:"security_only_eol"`
	CooldownViolations int `json:"cooldown_violations"`
	NotEvaluatedCount int `json:"not_evaluated_signals"`

	DepsDevRequests   int `json:"depsdev_http_requests"`
	RegistryRequests  int `json:"registry_http_requests"`
	CacheHits         int `json:"cache_hits"`
	CacheMisses       int `json:"cache_misses"`
}

// Report is the complete enrichment result for an SBOM document.
type Report struct {
	SBOMFormat  string            `json:"sbom_format"`
	EvaluatedAt time.Time         `json:"evaluated_at"`
	OfflineMode bool              `json:"offline_mode"`
	Components  []ComponentReport `json:"components"`
	Summary     Summary           `json:"summary"`
}

// Pipeline holds the shared clients and caches across enrichment runs.
type Pipeline struct {
	opts      Options
	depsDev   *registry.DepsDevClient
	packument *registry.PackumentClient
	eolClient *eol.Client
}

// NewPipeline constructs a dependency intelligence pipeline.
func NewPipeline(opts Options) (*Pipeline, error) {
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	eolCli, err := eol.NewClient(opts.EOLFeedURL, opts.Offline, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	eolCli.Now = opts.Now
	return &Pipeline{
		opts:      opts,
		depsDev:   registry.NewDepsDevClient(opts.DepsDevURL, opts.Offline, opts.HTTPClient),
		packument: registry.NewPackumentClient(opts.Offline, opts.HTTPClient),
		eolClient: eolCli,
	}, nil
}

// DepsDev exposes the underlying deps.dev client (used in tests for custom URLs).
func (p *Pipeline) DepsDev() *registry.DepsDevClient { return p.depsDev }

// Packument exposes the underlying registry packument client.
func (p *Pipeline) Packument() *registry.PackumentClient { return p.packument }

// Run enriches every component in doc.
func (p *Pipeline) Run(ctx context.Context, doc *sbom.Document) *Report {
	now := p.opts.Now()
	coords := make([]purl.Coordinate, len(doc.Components))
	validCoords := make([]purl.Coordinate, 0, len(doc.Components))

	for i, comp := range doc.Components {
		c, ok := purl.Parse(comp.PURL)
		if ok {
			if c.Version == "" && comp.Version != "" {
				c.Version = comp.Version
			}
			coords[i] = c
			validCoords = append(validCoords, c)
		}
	}

	// 1. Batch-resolve version timestamps & provenance via deps.dev (#529).
	batchIntel := p.depsDev.LookupVersionsBatch(ctx, validCoords)

	reports := make([]ComponentReport, 0, len(doc.Components))
	var sum Summary
	sum.TotalComponents = len(doc.Components)

	for i, comp := range doc.Components {
		c := coords[i]
		rep := ComponentReport{
			Name:                 comp.Name,
			Version:              comp.Version,
			PURL:                 comp.PURL,
			VersionDistance:      semver.DistanceUnknown,
			VersionDistanceLabel: "unknown",
			VersionStatus:        registry.VersionNotEvaluated,
			Provenance:           registry.ProvenanceNotEvaluated,
			Integrity:            registry.IntegrityUnverifiable,
			EOL:                  eol.Result{Status: eol.StatusUnknown},
		}
		if c.Type == "" {
			rep.VersionDistanceLabel = "invalid_purl"
			reports = append(reports, rep)
			continue
		}
		if rep.Version == "" {
			rep.Version = c.Version
		}

		// Signal 1: Outdated & version distance (#509)
		horizon := p.depsDev.LookupHorizon(ctx, c)
		if horizon.Evaluated {
			rep.LatestVersion = horizon.LatestVersion
			rep.VersionDistance = semver.ComputeDistance(c.Version, horizon.LatestVersion)
			rep.VersionDistanceLabel = rep.VersionDistance.String()
		} else if horizon.Reason == "offline_mode" || horizon.Reason == "rate_limited" || horizon.Reason == "network_error" {
			rep.VersionDistanceLabel = "not_evaluated (" + horizon.Reason + ")"
			sum.NotEvaluatedCount++
		} else if horizon.Reason != "unsupported_ecosystem" && horizon.Reason != "" {
			rep.VersionDistanceLabel = "unknown (" + horizon.Reason + ")"
		}

		switch rep.VersionDistance {
		case semver.DistanceMajor:
			sum.OutdatedMajor++
		case semver.DistanceMinor:
			sum.OutdatedMinor++
		case semver.DistancePatch:
			sum.OutdatedPatch++
		}

		// Signal 2: Version publication date, cooldown & provenance (#529)
		if vi, ok := batchIntel[c.Raw]; ok {
			if vi.Reason == "unsupported_ecosystem" {
				rep.Provenance = "-"
			} else {
				rep.Provenance = vi.Provenance
			}
			if vi.PublishedAt != nil {
				rep.PublishedAt = vi.PublishedAt
				days := int(now.Sub(*vi.PublishedAt).Hours() / 24)
				if days < 0 {
					days = 0
				}
				rep.AgeDays = &days
				if p.opts.CooldownDays > 0 && days < p.opts.CooldownDays {
					rep.CooldownFlagged = true
					sum.CooldownViolations++
				}
			}
			if vi.Provenance == registry.ProvenanceNotEvaluated && vi.Reason != "unsupported_ecosystem" {
				sum.NotEvaluatedCount++
			}
		}

		// Signal 3 & 4: Registry deprecated/yanked (#529) + checksum verification (#516)
		meta := p.packument.Inspect(ctx, c)
		if meta.Evaluated {
			rep.VersionStatus = meta.Status
			rep.StatusMessage = meta.StatusMessage
			if meta.Status == registry.VersionDeprecated || meta.Status == registry.VersionYanked {
				sum.DeprecatedOrYank++
			}
		} else if meta.Reason == "unsupported_ecosystem" {
			// Ecosystems without packument inspection fall back to deps.dev existence.
			if vi, ok := batchIntel[c.Raw]; ok && vi.Evaluated {
				rep.VersionStatus = registry.VersionOK
			} else if vi, ok := batchIntel[c.Raw]; ok && vi.Reason == "unsupported_ecosystem" {
				rep.VersionStatus = "-"
			}
		} else {
			rep.StatusMessage = meta.Reason
			sum.NotEvaluatedCount++
		}

		rep.Integrity, rep.IntegrityDetail = registry.VerifyIntegrity(comp.Hashes, meta)
		switch rep.Integrity {
		case registry.IntegrityVerified:
			sum.IntegrityVerified++
		case registry.IntegrityMismatch:
			sum.IntegrityMismatch++
		case registry.IntegrityNotEvaluated:
			sum.NotEvaluatedCount++
		}

		// Signal 5: End-of-Life / End-of-Support (#510)
		rep.EOL = p.eolClient.Evaluate(ctx, c)
		switch rep.EOL.Status {
		case eol.StatusEOL:
			sum.PastEOL++
		case eol.StatusSecurityOnly:
			sum.SecurityOnlyEOL++
		case eol.StatusNotEvaluated:
			sum.NotEvaluatedCount++
		}

		reports = append(reports, rep)
	}

	h1, m1, _ := p.depsDev.CacheStats()
	h2, m2, _ := p.packument.CacheStats()
	h3, m3, _ := p.eolClient.CacheStats()
	sum.DepsDevRequests = p.depsDev.HTTPRequests
	sum.RegistryRequests = p.packument.HTTPRequests
	sum.CacheHits = h1 + h2 + h3
	sum.CacheMisses = m1 + m2 + m3

	return &Report{
		SBOMFormat:  doc.Format,
		EvaluatedAt: now,
		OfflineMode: p.opts.Offline,
		Components:  reports,
		Summary:     sum,
	}
}
