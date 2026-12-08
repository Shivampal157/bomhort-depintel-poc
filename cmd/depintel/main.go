package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/enrich"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/eol"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/sbom"
)

func main() {
	var (
		sbomPath     = flag.String("sbom", "testdata/sample-sbom.cdx.json", "Path to CycloneDX or SPDX JSON SBOM")
		format       = flag.String("format", "table", "Output format: table or json")
		offline      = flag.Bool("offline", false, "Disable network calls; report uncached external signals as not_evaluated")
		eolURL       = flag.String("eol-url", eol.DefaultFeedURL, "endoflife.date base URL or file:// mirror directory")
		depsDevURL   = flag.String("depsdev-url", "", "Override deps.dev base URL")
		cooldownDays = flag.Int("cooldown-days", 14, "Flag versions published fewer than N days ago (0 to disable)")
		timeout      = flag.Duration("timeout", 45*time.Second, "Overall enrichment timeout")
	)
	flag.Parse()

	doc, err := sbom.LoadFile(*sbomPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading SBOM %s: %v\n", *sbomPath, err)
		os.Exit(1)
	}

	pipe, err := enrich.NewPipeline(enrich.Options{
		DepsDevURL:   *depsDevURL,
		EOLFeedURL:   *eolURL,
		Offline:      *offline,
		CooldownDays: *cooldownDays,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error initializing pipeline: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	report := pipe.Run(ctx, doc)

	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "error encoding JSON: %v\n", err)
			os.Exit(1)
		}
	case "table":
		renderTable(report)
	default:
		fmt.Fprintf(os.Stderr, "unknown -format %q (want table or json)\n", *format)
		os.Exit(1)
	}
}

func renderTable(r *enrich.Report) {
	mode := "online"
	if r.OfflineMode {
		mode = "offline (air-gapped)"
	}
	fmt.Printf("SBOM Format: %s | Components: %d | Mode: %s\n\n",
		r.SBOMFormat, len(r.Components), mode)

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "COMPONENT\tINSTALLED\tLATEST\tDISTANCE\tPUB_STATUS\tPROVENANCE\tINTEGRITY\tEOL")
	fmt.Fprintln(tw, "---------\t---------\t------\t--------\t----------\t----------\t---------\t---")

	for _, c := range r.Components {
		latest := c.LatestVersion
		if latest == "" {
			latest = "-"
		}
		dist := fmt.Sprintf("%s (%d)", c.VersionDistanceLabel, c.VersionDistance)
		if strings.HasPrefix(c.VersionDistanceLabel, "not_evaluated") || strings.HasPrefix(c.VersionDistanceLabel, "unknown") {
			dist = c.VersionDistanceLabel
		}
		pubStatus := string(c.VersionStatus)
		if c.CooldownFlagged && c.AgeDays != nil {
			pubStatus = fmt.Sprintf("%s (<%dd old)", pubStatus, *c.AgeDays+1)
		}
		eolCell := formatEOL(c.EOL)

		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			truncate(c.Name, 30),
			truncate(c.Version, 22),
			truncate(latest, 14),
			dist,
			pubStatus,
			c.Provenance,
			c.Integrity,
			eolCell,
		)
	}
	_ = tw.Flush()

	s := r.Summary
	fmt.Println("\nSummary:")
	fmt.Printf("  Version lag       : %d major, %d minor, %d patch behind\n",
		s.OutdatedMajor, s.OutdatedMinor, s.OutdatedPatch)
	fmt.Printf("  Publication flags : %d deprecated/yanked, %d cooldown violations\n",
		s.DeprecatedOrYank, s.CooldownViolations)
	fmt.Printf("  Artifact hashes   : %d verified, %d mismatch\n",
		s.IntegrityVerified, s.IntegrityMismatch)
	fmt.Printf("  Lifecycle (EOL)   : %d past EOL, %d security-only\n",
		s.PastEOL, s.SecurityOnlyEOL)
	fmt.Printf("  Not evaluated     : %d signal lookups skipped or unreachable\n",
		s.NotEvaluatedCount)
	fmt.Printf("  Enrichment I/O    : %d deps.dev HTTP calls, %d registry HTTP calls | cache %d hits / %d misses\n",
		s.DepsDevRequests, s.RegistryRequests, s.CacheHits, s.CacheMisses)
}

func formatEOL(e eol.Result) string {
	switch e.Status {
	case eol.StatusEOL:
		if e.EOLDate != "" {
			return fmt.Sprintf("eol (%s %s, ended %s)", e.Product, e.Cycle, e.EOLDate)
		}
		return fmt.Sprintf("eol (%s %s)", e.Product, e.Cycle)
	case eol.StatusSecurityOnly:
		if e.EOLDate != "" {
			return fmt.Sprintf("security-only (%s %s, eol %s)", e.Product, e.Cycle, e.EOLDate)
		}
		return fmt.Sprintf("security-only (%s %s)", e.Product, e.Cycle)
	case eol.StatusSupported:
		if e.DaysUntilEOL != nil && *e.DaysUntilEOL <= 90 {
			return fmt.Sprintf("supported (%s %s, %dd left)", e.Product, e.Cycle, *e.DaysUntilEOL)
		}
		return fmt.Sprintf("supported (%s %s)", e.Product, e.Cycle)
	case eol.StatusNotEvaluated:
		return "not_evaluated (" + e.Reason + ")"
	default:
		return "-"
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
