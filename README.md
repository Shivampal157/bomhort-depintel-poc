# bomhort-depintel-poc

[![CI](https://github.com/Shivampal157/bomhort-depintel-poc/actions/workflows/ci.yml/badge.svg)](https://github.com/Shivampal157/bomhort-depintel-poc/actions/workflows/ci.yml)

Standalone Go prototype for the **BOMHort: Dependency Intelligence** enrichment layer (OpenSSF Mentorship 2027).

Because the tracking issues in [`seebom-labs/BOMHort`](https://github.com/seebom-labs/BOMHort) carry the `mentorship-reserved` label, this prototype is maintained in a separate repository rather than submitted as premature upstream pull requests. It validates the shared caching and resilience plumbing, upstream API payloads, air-gapped mirror behavior, and ClickHouse-aligned data structures using **only the Go standard library** (zero external dependencies, matching BOMHort's 7-dependency budget).

---

## 1. Architecture & Data-Flow Graphs

### Grouped Pipeline Architecture

BOMHort's `cmd/parsing-worker` already queries ecosystem registries and `deps.dev` during license resolution. Rather than introducing a separate crawler that multiplies registry traffic, this prototype models a shared enrichment layer that extracts version lag, publication health, provenance, and checksum verification in the same lookup pass, while surfacing unreachable sources explicitly as `not_evaluated`.

```mermaid
flowchart TD
    subgraph Input["1. SBOM Input Layer"]
        CDX["CycloneDX 1.4-1.6 JSON (flat + nested)"]
        SPDX["SPDX 2.3 JSON"]
        Loader["internal/sbom: PURL + Declared Hash Extractor"]
        CDX --> Loader
        SPDX --> Loader
    end

    subgraph Plumbing["2. Shared Resilience & Cache Layer (#481, #489)"]
        Dedup["internal/enrich: Deduplicator per (system, package, version)"]
        Cache["internal/cache: Definite-Answer-Only TTL Cache"]
        Limiter["internal/ratelimit: Token Bucket + 429/503 Backoff"]
        Dedup --> Cache
        Cache --> Limiter
    end

    subgraph Sources["3. External & Mirrored Intelligence Sources"]
        DepsDev["api.deps.dev (v3alpha/versionbatch + v3/packages)"]
        Packument["npm / PyPI / crates.io (Single Packument GET)"]
        EOLFeed["endoflife.date (HTTPS or Air-Gapped file:// Mirror)"]
    end

    subgraph Signals["4. ClickHouse-Aligned Signals"]
        S509["#509 Version Distance (UInt8: 0..3, 255=unknown)"]
        S529["#529 Pub Status (deprecated/yanked) + Cooldown + SLSA"]
        S516["#516 Integrity (verified | mismatch | unverifiable)"]
        S510["#510 Lifecycle (supported | security-only | eol)"]
        Guard["Explicit not_evaluated State on Offline / 5xx"]
    end

    Loader --> Dedup
    Limiter -->|"1 batch POST <= 5000 versions"| DepsDev
    Limiter -->|"Reused from license pass"| Packument
    Limiter -->|"Per product JSON"| EOLFeed

    DepsDev --> S509
    DepsDev --> S529
    Packument --> S529
    Packument --> S516
    EOLFeed --> S510
    Cache -.->|"Transient failure / offline"| Guard
```

### Definite-Only Cache & Failure State Machine (`#481`, `#489`)

A transient registry outage or air-gapped network boundary must never write a permanent negative entry into `registry_license_cache`. Only `200 OK` and definitive `404 Not Found` outcomes enter the cache:

```mermaid
stateDiagram-v2
    [*] --> CacheLookup
    CacheLookup --> HitPositive: cached entry (Found = true)
    CacheLookup --> HitNegative: cached 404 (not_published)
    CacheLookup --> CheckOffline: cache miss or TTL expired

    CheckOffline --> EmitNotEvaluated: --offline without local mirror
    CheckOffline --> UpstreamRequest: online or file:// mirror

    UpstreamRequest --> CachePositive: HTTP 200 OK
    UpstreamRequest --> CacheNegative: HTTP 404 Not Found
    UpstreamRequest --> BackoffRetry: HTTP 429 or 503
    UpstreamRequest --> EmitNotEvaluated: timeout / 500 / decode error

    BackoffRetry --> CachePositive: retry succeeded (200 OK)
    BackoffRetry --> EmitNotEvaluated: retries exhausted (cache untouched)

    CachePositive --> [*]
    CacheNegative --> [*]
    HitPositive --> [*]
    HitNegative --> [*]
    EmitNotEvaluated --> [*]
```

### Ingest Worker vs. Daily Refresher Sequence

Artifact checksums (`#516`) are immutable once a version is published, whereas `latest_version` (`#509`), `deprecated`/`yanked` flags (`#529`), and `eol_cycles` (`#510`) evolve over time:

```mermaid
sequenceDiagram
    autonumber
    participant W as cmd/parsing-worker
    participant C as Shared Cache
    participant D as api.deps.dev
    participant R as npm / PyPI / Cargo
    participant E as endoflife.date
    participant CH as ClickHouse
    participant Cron as cmd/cve-refresher

    rect rgb(235, 245, 255)
        Note over W,CH: SBOM Ingest Pass (runs once per uploaded SBOM)
        W->>C: Check cached horizon, versionbatch & packument
        W->>D: POST /v3alpha/versionbatch (publishedAt, SLSA/attestations)
        W->>D: GET /v3/systems/{sys}/packages/{pkg} (latest stable version)
        W->>R: GET packument (license + deprecated/yanked + SRI/hex digests)
        W->>W: Verify SBOM hashes against registry digests (#516, immutable)
        W->>CH: Insert sbom_packages parallel arrays + persist definite cache rows
    end

    rect rgb(245, 250, 240)
        Note over CH,Cron: Daily Fleet Refresh Pass (runs alongside daily OSV scan)
        Cron->>CH: Load distinct fleet PURLs & active products
        Cron->>D: Refresh latest_version & version_distance (#509)
        Cron->>R: Refresh mutable deprecated / yanked status (#529)
        Cron->>E: Sync eol_cycles for products present in fleet (#510)
        Note right of Cron: Skips immutable hash re-verification (#516)
        Cron->>CH: Upsert eol_cycles (ReplacingMergeTree) & updated status rows
    end
```

### Upstream HTTP Call Reduction (100-Component SBOM, 40 Unique PURLs, 30 Packages, 5 EOL Products)

```mermaid
xychart-beta
    title "Upstream HTTP Calls per 100-Component SBOM"
    x-axis ["Naive Per-Signal Fetch", "Shared Pipeline (Cold Cache)", "Net-New Beyond License Pass", "Shared Pipeline (Warm Cache)"]
    y-axis "HTTP Requests" 0 --> 260
    bar [240, 66, 36, 0]
```

- **Naive per-signal fetch (`~240` calls):** Querying version lag, provenance, deprecation/yank status, checksums, and EOL separately per component without PURL deduplication or `versionbatch`.
- **Shared pipeline on cold cache (`66` calls):** `1` `deps.dev` `versionbatch` POST (all 40 unique PURLs) + `30` package horizon GETs + `30` registry packument GETs (serving both `#529` and `#516`) + `5` `endoflife.date` product GETs.
- **Net-new calls inside BOMHort (`36` calls):** Because BOMHort's license resolvers already fetch those `30` registry packuments on a cold cache, piggybacking `#516` and `#529` onto the existing response adds zero extra registry round-trips.
- **Shared pipeline on warm cache (`0` calls):** Subsequent SBOMs sharing those dependencies resolve entirely from cache within TTL.

---

## 2. Mapping to BOMHort Issues

| BOMHort Issue | Capability | Prototype Package | Key Details Validated |
|---|---|---|---|
| `#481`, `#489` | Shared definite-only cache & rate limiting | [`internal/cache`](internal/cache/cache.go), [`internal/ratelimit`](internal/ratelimit/bucket.go) | HTTP `404` caches `not_published`; `429`/`5xx`, timeouts, and `--offline` never poison the cache |
| `#509` | Outdated components & version distance | [`internal/semver`](internal/semver/distance.go), [`internal/registry`](internal/registry/depsdev.go) | `UInt8` encoding (`0=current`, `1=patch`, `2=minor`, `3=major`, `255=unknown`); ignores upstream pre-releases and refuses to guess Go pseudo-versions |
| `#510` | Runtime, framework & OS distro EOL | [`internal/eol`](internal/eol/client.go), [`products.json`](internal/eol/products.json) | Handles `endoflife.date` polymorphic `bool \| YYYY-MM-DD` fields, OS `?distro=` qualifiers, and air-gapped `file://` mirrors |
| `#529` | Publication status, cooldown & provenance | [`internal/registry/depsdev.go`](internal/registry/depsdev.go), [`packument.go`](internal/registry/packument.go) | Batch `publishedAt` + cooldown window check, `none \| attested \| slsa` provenance, and npm `deprecated` / PyPI & Cargo `yanked` reasons |
| `#516` | SBOM checksum verification | [`internal/registry/packument.go`](internal/registry/packument.go), [`internal/sbom`](internal/sbom/loader.go) | Verifies CycloneDX `hashes[]` and SPDX `checksums[]` against registry digests (`verified \| mismatch \| unverifiable \| not_evaluated`), including SRI base64-to-hex decoding |

## 3. Repository Layout

```text
.
├── cmd/depintel/main.go             # CLI entrypoint (-sbom, -format table|json, -offline, -eol-url, -cooldown-days)
├── internal/
│   ├── cache/                       # Definite-answer-only generic TTL cache (#481, #489)
│   ├── ratelimit/                   # Stdlib token-bucket limiter with context cancellation
│   ├── purl/                        # Zero-dependency Package URL parser (scoped npm, URL-encoding, qualifiers)
│   ├── semver/                      # SemVer 2.0 comparison, latest-stable selection, UInt8 lag buckets (#509)
│   ├── eol/                         # endoflife.date client, embedded products.json rules, file:// mirror reader (#510)
│   ├── registry/                    # deps.dev batch/horizon client + npm/PyPI/Cargo packument & SRI verifier (#516, #529)
│   ├── sbom/                        # CycloneDX (1.4-1.6, including nested components) & SPDX 2.3 JSON loader
│   └── enrich/                      # Deduplicated pipeline coordinator & telemetry summary
└── testdata/
    ├── sample-sbom.cdx.json         # 10 real-world components exercising all signals against live upstream APIs
    └── eol-mirror/                  # Local endoflife.date JSON snapshot for air-gapped execution
```

---

## 4. Quick Start

Requires **Go 1.24+**. No external packages or API keys are needed.

```sh
# 1. Run all unit tests with the race detector
go test ./... -count=1 -race

# 2. Run live enrichment against api.deps.dev, endoflife.date, registry.npmjs.org, and pypi.org
go run ./cmd/depintel -sbom testdata/sample-sbom.cdx.json

# 3. Run in air-gapped mode with a local file:// EOL mirror
go run ./cmd/depintel -sbom testdata/sample-sbom.cdx.json \
  -offline \
  -eol-url "file://$(pwd)/testdata/eol-mirror"

# 4. Emit machine-readable JSON (mirrors proposed BOMHort API / ClickHouse fields)
go run ./cmd/depintel -sbom testdata/sample-sbom.cdx.json -format json
```

---

## 5. Verified Output

### Live Upstream Run

Executed against `testdata/sample-sbom.cdx.json`, which contains real package coordinates, `lodash@4.17.21`'s genuine upstream SHA-512 digest, an intentionally altered SHA-256 on `requests@2.31.0`, a yanked PyPI release (`cryptography@38.0.2`), a deprecated npm package (`request@2.88.2`), a SLSA-attested release (`sigstore@3.0.0`), a Go pseudo-version, and two container OS packages (`debian-10` and `ubuntu-24.04`):

```text
SBOM Format: CycloneDX 1.5 | Components: 10 | Mode: online

COMPONENT         INSTALLED               LATEST          DISTANCE     PUB_STATUS  PROVENANCE  INTEGRITY     EOL
---------         ---------               ------          --------     ----------  ----------  ---------     ---
lodash            4.17.21                 4.18.1          minor (2)    ok          none        verified      -
request           2.88.2                  2.88.2          current (0)  deprecated  none        unverifiable  -
sigstore          3.0.0                   5.0.1           major (3)    ok          slsa        unverifiable  -
cryptography      38.0.2                  51.0.1          major (3)    yanked      none        unverifiable  -
requests          2.31.0                  2.34.2          minor (2)    ok          none        mismatch      -
django            3.2.25                  6.1.4           major (3)    ok          none        unverifiable  eol (django 3.2, ended 2024-04-01)
golang.org/x/net  v0.23.0                 v0.63.0         minor (2)    ok          none        unverifiable  -
golang.org/x/exp  v0.0.0-202401121328...  v0.0.0-2026...  unknown      ok          none        unverifiable  -
libc6             2.28-10+deb10u2         -               unknown      -           -           unverifiable  eol (debian 10, ended 2024-06-30)
openssl           3.0.13-0ubuntu3.4       -               unknown      -           -           unverifiable  supported (ubuntu 24.04)

Summary:
  Version lag       : 3 major, 3 minor, 0 patch behind
  Publication flags : 2 deprecated/yanked, 0 cooldown violations
  Artifact hashes   : 1 verified, 1 mismatch
  Lifecycle (EOL)   : 2 past EOL, 0 security-only
  Not evaluated     : 0 signal lookups skipped or unreachable
  Enrichment I/O    : 9 deps.dev HTTP calls, 6 registry HTTP calls | cache 0 hits / 29 misses
```

### Air-Gapped Run (`-offline` + Local `file://` EOL Mirror)

When external registries cannot be reached, components are never silently counted as `current`, `ok`, or `verified`. Unreachable lookups report `not_evaluated (<reason>)`, while the local `file://` lifecycle mirror continues evaluating distro and framework EOL offline:

```text
SBOM Format: CycloneDX 1.5 | Components: 10 | Mode: offline (air-gapped)

COMPONENT         INSTALLED               LATEST  DISTANCE                      PUB_STATUS     PROVENANCE     INTEGRITY      EOL
---------         ---------               ------  --------                      ----------     ----------     ---------      ---
lodash            4.17.21                 -       not_evaluated (offline_mode)  not_evaluated  not_evaluated  not_evaluated  -
django            3.2.25                  -       not_evaluated (offline_mode)  not_evaluated  not_evaluated  unverifiable   eol (django 3.2, ended 2024-04-01)
libc6             2.28-10+deb10u2         -       unknown                       -              -              unverifiable   eol (debian 10, ended 2022-09-10)
openssl           3.0.13-0ubuntu3.4       -       unknown                       -              -              unverifiable   supported (ubuntu 24.04)
```

### Structured JSON Excerpt (`-format json`)

```json
{
  "name": "lodash",
  "version": "4.17.21",
  "purl": "pkg:npm/lodash@4.17.21",
  "latest_version": "4.18.1",
  "version_distance": 2,
  "version_distance_label": "minor",
  "published_at": "2021-02-20T15:42:16Z",
  "version_status": "ok",
  "provenance": "none",
  "integrity": "verified",
  "integrity_detail": "sha512 matched upstream registry",
  "eol": {
    "eol_status": "unknown"
  }
}
```

---

## 6. Real-World Upstream Quirks Surfaced During Testing

Building and running the prototype against live upstream APIs highlighted five concrete details that directly affect the in-tree BOMHort implementation:

1. **W3C Subresource Integrity (base64) vs. SBOM hex digests (`#516`):**
   npm's `dist.integrity` field serves base64-encoded SRI strings (`sha512-<base64>`), whereas CycloneDX `hashes[]` and SPDX `checksums[]` record lowercase hex digests. `registry.ParseSRIIntegrity` decodes SRI tokens into hex before comparison; without this conversion, valid SHA-512 checksums on npm packages fail to match and fall back to `unverifiable`.
2. **Polymorphic lifecycle fields in `endoflife.date` (`#510`):**
   `https://endoflife.date/api/<product>.json` mixes booleans and date strings in `eol`, `support`, and `lts` (for example `"support": false` when active support is ongoing, `"support": true` when ended without an exact date, or `"eol": "2024-04-01"`). `eol.FlexDate` and `eol.FlexLTS` custom unmarshalers handle both representations cleanly.
3. **Container OS EOL lives on PURL qualifiers, not standalone packages (`#510`):**
   Syft and Trivy container SBOMs rarely emit a synthetic `debian` or `ubuntu` package; instead, OS packages carry `?distro=debian-10` or `?distro=ubuntu-24.04`. `internal/eol/products.json` supports `"source": "distro"` rules alongside `"source": "version"` rules so base-image OS EOL is detected directly from package PURL qualifiers.
4. **File-level vs. release-level PyPI yanking (`#529`):**
   PyPI's `/pypi/<pkg>/<version>/json` marks `info.yanked` at the release level, while individual wheels/sdists in `urls[]` also carry `yanked` and `yanked_reason`. Checking both `info.yanked` and an all-files-yanked fallback ensures yanked reasons are preserved consistently.
5. **Go version prefix & pseudo-version handling (`#509`, `#529`):**
   `deps.dev` expects Go module versions with a leading `v` (`v0.23.0`), while some CycloneDX generators strip it (`0.23.0`). `registry.ToDepsDevKey` restores the `v` prefix for `GO` lookups, and `semver.IsGoPseudo` classifies commit-based pseudo-versions (`v0.0.0-yyyymmddhhmmss-abcdef...`) as `255` (`unknown`) rather than comparing `0.0.0` against tagged releases.

---

## 7. Proposed BOMHort ClickHouse Schema Sketch

```sql
-- Additive parallel arrays on sbom_packages (aligned with package_versions / package_license_sources)
ALTER TABLE sbom_packages
    ADD COLUMN IF NOT EXISTS package_latest_versions  Array(String),
    ADD COLUMN IF NOT EXISTS package_version_distance Array(UInt8),
    ADD COLUMN IF NOT EXISTS package_published_at     Array(Nullable(DateTime)),
    ADD COLUMN IF NOT EXISTS package_version_status   Array(LowCardinality(String)),
    ADD COLUMN IF NOT EXISTS package_provenance       Array(LowCardinality(String)),
    ADD COLUMN IF NOT EXISTS package_hashes           Array(String),
    ADD COLUMN IF NOT EXISTS package_integrity        Array(LowCardinality(String));

-- Product lifecycle table joined at query time (#510)
CREATE TABLE IF NOT EXISTS eol_cycles (
    product        LowCardinality(String),
    cycle          String,
    eol_date       Nullable(Date),
    eol_ended      UInt8,
    support_end    Nullable(Date),
    support_ended  UInt8,
    latest_version String,
    lts            UInt8,
    fetched_at     DateTime
) ENGINE = ReplacingMergeTree(fetched_at)
ORDER BY (product, cycle);
```

## 8. Prototype Boundaries

To keep this repository small and reviewable, the following items are intentionally left for the in-tree mentorship implementation:

- **Persistence:** Cache entries live in memory (`internal/cache.Store[T]`) rather than ClickHouse's `registry_license_cache`.
- **Additional registry backends:** npm, PyPI, Cargo, and `deps.dev` (covering Go, Maven, NuGet, npm, PyPI, Cargo) are wired up here; Maven Central `.sha1` sidecar fetches, NuGet registration `listed: false` checks, and `ClearlyDefined` (`#530`) belong in BOMHort's existing `internal/nuget`, `internal/clearlydefined`, and worker packages.
- **API & UI surfaces:** Filter query parameters (`?outdated=major`, `?version_status=yanked`, `?integrity=mismatch`), `GET /api/v1/eol`, and Angular virtual-scroll badges will target BOMHort's `cmd/api-gateway` and `ui/`.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
