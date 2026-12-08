# bomhort-depintel-poc

Standalone Go prototype for the **BOMHort: Dependency Intelligence** enrichment layer (OpenSSF Mentorship 2027).

Because the target tracking issues in [`seebom-labs/BOMHort`](https://github.com/seebom-labs/BOMHort) carry the `mentorship-reserved` label, this prototype lives in a separate repository rather than as premature upstream pull requests. It validates the shared enrichment plumbing, upstream API contracts, air-gapped behavior, and data representations using **only the Go standard library** (zero external dependencies, matching BOMHort's dependency policy).

## Scope Mapped to BOMHort Issues

| BOMHort Issue | Signal / Plumbing | Prototype Package |
|---|---|---|
| `#481`, `#489` | Definite-answer-only TTL cache; HTTP 404 caches `not_published`, while 429/5xx, timeouts, and offline runs never poison the cache | `internal/cache`, `internal/ratelimit` |
| `#509` | Latest stable upstream version and `UInt8` version distance (`0=current`, `1=patch`, `2=minor`, `3=major`, `255=unknown`) | `internal/semver`, `internal/registry` |
| `#510` | Runtime, framework, and OS distro lifecycle (`supported`, `security-only`, `eol`, `unknown`, `not_evaluated`) via `endoflife.date` or local `file://` mirror | `internal/eol` |
| `#529` | Publication timestamp, cooldown age check, `deprecated` / `yanked` detection, and build provenance (`none`, `attested`, `slsa`) via `deps.dev` `v3alpha/versionbatch` + registry metadata | `internal/registry` |
| `#516` | CycloneDX `hashes[]` and SPDX `checksums[]` verification against upstream registry digests (`verified`, `mismatch`, `unverifiable`, `not_evaluated`) | `internal/registry`, `internal/sbom` |

## Quick Start

Requires Go 1.24+.

```sh
# Run unit tests (includes race detector, SRI decoding, 503 recovery, and air-gapped mirror tests)
go test ./... -count=1 -race

# Live enrichment against api.deps.dev, endoflife.date, registry.npmjs.org, and pypi.org
go run ./cmd/depintel -sbom testdata/sample-sbom.cdx.json

# Air-gapped run using a local file:// EOL mirror; unreachable registries report not_evaluated
go run ./cmd/depintel -sbom testdata/sample-sbom.cdx.json -offline -eol-url "file://$(pwd)/testdata/eol-mirror"

# Structured JSON output
go run ./cmd/depintel -sbom testdata/sample-sbom.cdx.json -format json
```

## Sample Output

### Live Mode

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

### Air-Gapped Mode (`-offline` with Local `file://` EOL Mirror)

Unreachable external registries are surfaced explicitly as `not_evaluated` rather than counted as clean or current, while locally mirrored lifecycle feeds continue evaluating normally:

```text
SBOM Format: CycloneDX 1.5 | Components: 10 | Mode: offline (air-gapped)

COMPONENT         INSTALLED               LATEST  DISTANCE                      PUB_STATUS     PROVENANCE     INTEGRITY      EOL
---------         ---------               ------  --------                      ----------     ----------     ---------      ---
lodash            4.17.21                 -       not_evaluated (offline_mode)  not_evaluated  not_evaluated  not_evaluated  -
django            3.2.25                  -       not_evaluated (offline_mode)  not_evaluated  not_evaluated  unverifiable   eol (django 3.2, ended 2024-04-01)
libc6             2.28-10+deb10u2         -       unknown                       -              -              unverifiable   eol (debian 10, ended 2022-09-10)
openssl           3.0.13-0ubuntu3.4       -       unknown                       -              -              unverifiable   supported (ubuntu 24.04)
```

## Implementation Notes & Upstream API Quirks Verified

1. **Single-pass metadata extraction (`#509`, `#516`, `#529`):**
   - `POST /v3alpha/versionbatch` on `api.deps.dev` resolves `publishedAt`, `isDefault`, `slsaProvenances[]`, and `attestations[]` for up to 5,000 `(system, name, version)` keys in one request.
   - Registry packument calls (`registry.npmjs.org/<pkg>/<ver>`, `pypi.org/pypi/<pkg>/<ver>/json`, `crates.io/api/v1/crates/<pkg>/<ver>`) extract `deprecated` / `yanked` status and official artifact digests from the same response body. In BOMHort's `parsing-worker`, this folds directly into the existing license-resolver pass without adding extra registry round-trips.
2. **SRI base64 vs. SBOM hex digests (`#516`):**
   - npm's `dist.integrity` publishes W3C Subresource Integrity strings (`sha512-<base64>`), whereas CycloneDX `hashes[]` and SPDX `checksums[]` store hex strings. `registry.ParseSRIIntegrity` decodes SRI digests into canonical hex before comparing, avoiding false `unverifiable` results on SHA-512 npm components.
3. **Polymorphic `endoflife.date` fields (`#510`):**
   - `endoflife.date/api/<product>.json` encodes `eol`, `support`, and `lts` as either a boolean (`false` = still supported, `true` = ended) or an ISO date string (`"2024-04-01"`). `eol.FlexDate` and `eol.FlexLTS` handle both shapes without schema failures.
   - Container SBOMs rarely include a standalone distro package; `internal/eol/products.json` supports extracting cycles from both component versions (`pkg:pypi/django@3.2.25` -> `django` `3.2`) and OS PURL qualifiers (`pkg:deb/debian/libc6@...?distro=debian-10` -> `debian` `10`).
4. **Never guessing non-SemVer versions (`#509`):**
   - Go module pseudo-versions (`v0.0.0-20240112132812-db7319d0e0e3`) and distro revisions (`2.28-10+deb10u2`) return `DistanceUnknown` (`255`). Upstream pre-releases are ignored when choosing the latest stable release so an RC tag never flags a current stable version as outdated.
5. **Definite-only negative caching (`#481`, `#489`):**
   - `cache.Store.StoreNegative` ignores empty negative reasons. Transient `429`/`503` responses are retried with bounded backoff and, if still failing, surface as `not_evaluated` so the next worker run or `cve-refresher` pass retries cleanly.

## How This Maps into BOMHort

- **Shared cache & resilience (`backend/internal/license` / enrichment cache):** Extend `ResolverCache` so per-version registry payloads populate license, `version_status`, and `digests` in a single cached struct persisted alongside `registry_license_cache`.
- **ClickHouse schema alignment:**
  - Additive parallel arrays on `sbom_packages`:
    - `package_latest_versions Array(String)` and `package_version_distance Array(UInt8)` (`0|1|2|3|255`)
    - `package_published_at Array(Nullable(DateTime))`, `package_version_status Array(LowCardinality(String))`, `package_provenance Array(LowCardinality(String))`
    - `package_hashes Array(String)` and `package_integrity Array(LowCardinality(String))`
  - Lifecycle table `eol_cycles` (`ReplacingMergeTree(fetched_at)` keyed by `(product, cycle)`), refreshed daily by `cmd/cve-refresher` for products present in the fleet and joined at query time.

## License

Apache License 2.0. See [LICENSE](LICENSE).
