# bomhort-depintel-poc

[![CI](https://github.com/Shivampal157/bomhort-depintel-poc/actions/workflows/ci.yml/badge.svg)](https://github.com/Shivampal157/bomhort-depintel-poc/actions/workflows/ci.yml)

Standalone Go prototype for the **BOMHort: Dependency Intelligence** enrichment layer (OpenSSF Mentorship 2027).

Because the tracking issues in [`seebom-labs/BOMHort`](https://github.com/seebom-labs/BOMHort) carry the `mentorship-reserved` label, this prototype is maintained in a separate repository rather than submitted as premature upstream pull requests. It validates the shared caching and resilience plumbing, upstream API payloads, air-gapped mirror behavior, and ClickHouse-aligned data structures using **only the Go standard library** (zero external dependencies, matching BOMHort's 7-dependency budget).

---

## Architecture & Single-Pass Enrichment Flow

BOMHort's `cmd/parsing-worker` already queries ecosystem registries and `deps.dev` during license resolution. Rather than introducing a separate background crawler that doubles registry traffic, this prototype models a shared enrichment layer that extracts version lag, publication health, provenance, and checksum verification in the same lookup pass, while surfacing unreachable sources explicitly as `not_evaluated`.

```mermaid
flowchart LR
    SBOM["CycloneDX / SPDX JSON"] --> Loader["internal/sbom\n(PURLs + declared hashes)"]
    Loader --> Pipe["internal/enrich\n(deduplicated per PURL)"]

    Pipe --> Cache["internal/cache + ratelimit\n(definite-only TTL cache,\ntoken bucket, 429/503 retry)"]

    Cache -->|"POST /v3alpha/versionbatch\nGET /v3/systems/.../packages"| DepsDev["api.deps.dev\npublishedAt, SLSA/attestations,\nlatest stable version"]
    Cache -->|"Single GET per version"| Reg["npm / PyPI / crates.io\ndeprecated & yanked status +\nSRI / hex artifact digests"]
    Cache -->|"HTTPS or file:// mirror"| EOL["endoflife.date\nsupported | security-only | eol"]

    DepsDev --> Report["ComponentReport\n(explicit not_evaluated on offline/5xx)"]
    Reg --> Report
    EOL --> Report
```

## Mapping to BOMHort Issues

| BOMHort Issue | Capability | Prototype Package | Key Details Validated |
|---|---|---|---|
| `#481`, `#489` | Shared definite-only cache & rate limiting | [`internal/cache`](internal/cache/cache.go), [`internal/ratelimit`](internal/ratelimit/bucket.go) | HTTP `404` caches `not_published`; `429`/`5xx`, timeouts, and `--offline` never poison the cache |
| `#509` | Outdated components & version distance | [`internal/semver`](internal/semver/distance.go), [`internal/registry`](internal/registry/depsdev.go) | `UInt8` encoding (`0=current`, `1=patch`, `2=minor`, `3=major`, `255=unknown`); ignores upstream pre-releases and refuses to guess Go pseudo-versions |
| `#510` | Runtime, framework & OS distro EOL | [`internal/eol`](internal/eol/client.go), [`products.json`](internal/eol/products.json) | Handles `endoflife.date` polymorphic `bool \| YYYY-MM-DD` fields, OS `?distro=` qualifiers, and air-gapped `file://` mirrors |
| `#529` | Publication status, cooldown & provenance | [`internal/registry/depsdev.go`](internal/registry/depsdev.go), [`packument.go`](internal/registry/packument.go) | Batch `publishedAt` + cooldown window check, `none \| attested \| slsa` provenance, and npm `deprecated` / PyPI & Cargo `yanked` reasons |
| `#516` | SBOM checksum verification | [`internal/registry/packument.go`](internal/registry/packument.go), [`internal/sbom`](internal/sbom/loader.go) | Verifies CycloneDX `hashes[]` and SPDX `checksums[]` against registry digests (`verified \| mismatch \| unverifiable \| not_evaluated`), including SRI base64-to-hex decoding |

## Repository Layout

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

## Quick Start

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

## Verified Output

### 1. Live Upstream Run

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

### 2. Air-Gapped Run (`-offline` + Local `file://` EOL Mirror)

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

### 3. Structured JSON Excerpt (`-format json`)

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

## Real-World Upstream Quirks Surfaced During Testing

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

## Proposed BOMHort Integration Blueprint

### Responsibility Split Across Services

- **`cmd/parsing-worker` (ingest time):**
  - Piggybacks on the existing registry/deps.dev pass during license resolution so no duplicate packument requests are sent.
  - Computes `package_hashes` and `package_integrity` once at ingest (published registry artifact digests are immutable).
  - Evaluates initial `package_latest_versions`, `package_version_distance`, `package_published_at`, `package_version_status`, and `package_provenance`.
  - Respects operator opt-outs: `SKIP_LATEST_VERSION_RESOLVE=true`, `SKIP_INTEGRITY_CHECK=true`, `SKIP_EOL=true`.
- **`cmd/cve-refresher` (daily fleet pass):**
  - Re-evaluates mutable signals (`latest_version`, `version_distance`, `version_status`) across distinct fleet PURLs in the same pass as daily OSV refreshes.
  - Syncs `eol_cycles` from `EOL_FEED_URL` (default `https://endoflife.date`, or `file://` / internal HTTPS mirror) only for products actually present in `sbom_packages`.
  - Skips re-verifying immutable artifact checksums.

### Additive ClickHouse Schema Sketch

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

## Prototype Boundaries

To keep this repository small and reviewable, the following items are intentionally left for the in-tree mentorship implementation:

- **Persistence:** Cache entries live in memory (`internal/cache.Store[T]`) rather than ClickHouse's `registry_license_cache`.
- **Additional registry backends:** npm, PyPI, Cargo, and `deps.dev` (covering Go, Maven, NuGet, npm, PyPI, Cargo) are wired up here; Maven Central `.sha1` sidecar fetches, NuGet registration `listed: false` checks, and `ClearlyDefined` (`#530`) belong in BOMHort's existing `internal/nuget`, `internal/clearlydefined`, and worker packages.
- **API & UI surfaces:** Filter query parameters (`?outdated=major`, `?version_status=yanked`, `?integrity=mismatch`), `GET /api/v1/eol`, and Angular virtual-scroll badges will target BOMHort's `cmd/api-gateway` and `ui/`.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
