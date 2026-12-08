package registry

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/cache"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/purl"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/ratelimit"
)

const (
	DefaultNPMURL   = "https://registry.npmjs.org"
	DefaultPyPIURL  = "https://pypi.org"
	DefaultCargoURL = "https://crates.io"

	maxPackumentBody = 10 << 20
)

// VersionStatus matches the publication status enum in BOMHort #529.
type VersionStatus string

const (
	VersionOK           VersionStatus = "ok"
	VersionDeprecated   VersionStatus = "deprecated"
	VersionYanked       VersionStatus = "yanked"
	VersionRetracted    VersionStatus = "retracted"
	VersionUnlisted     VersionStatus = "unlisted"
	VersionNotEvaluated VersionStatus = "not_evaluated"
)

// IntegrityStatus matches the checksum verification enum in BOMHort #516.
type IntegrityStatus string

const (
	IntegrityVerified     IntegrityStatus = "verified"
	IntegrityMismatch     IntegrityStatus = "mismatch"
	IntegrityUnverifiable IntegrityStatus = "unverifiable"
	IntegrityNotEvaluated IntegrityStatus = "not_evaluated"
)

// ArtifactHash holds one normalized algorithm:hex digest from an SBOM or registry.
type ArtifactHash struct {
	Algorithm string `json:"algorithm"` // "sha1", "sha256", "sha512"
	Hex       string `json:"hex"`
}

// PackumentMeta holds the registry-native metadata for a single package version,
// extracted in one pass to serve both #529 (deprecated/yanked) and #516 (hashes).
type PackumentMeta struct {
	Status        VersionStatus  `json:"version_status"`
	StatusMessage string         `json:"status_message,omitempty"`
	Digests       []ArtifactHash `json:"digests,omitempty"`
	Evaluated     bool           `json:"evaluated"`
	Reason        string         `json:"reason,omitempty"`
}

// PackumentClient queries npm, PyPI, and crates.io for version status and digests.
type PackumentClient struct {
	NPMURL       string
	PyPIURL      string
	CargoURL     string
	Offline      bool
	httpClient   *http.Client
	limiter      *ratelimit.Bucket
	metaCache    *cache.Store[PackumentMeta]
	HTTPRequests int
}

// NewPackumentClient builds a registry metadata inspector.
func NewPackumentClient(offline bool, httpClient *http.Client) *PackumentClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &PackumentClient{
		NPMURL:     DefaultNPMURL,
		PyPIURL:    DefaultPyPIURL,
		CargoURL:   DefaultCargoURL,
		Offline:    offline,
		httpClient: httpClient,
		limiter:    ratelimit.NewBucket(4.0, 8),
		metaCache:  cache.New[PackumentMeta](12 * time.Hour),
	}
}

// CacheStats returns hits, misses, and entry counts for the packument cache.
func (p *PackumentClient) CacheStats() (hits, misses, size int) {
	return p.metaCache.Stats()
}

// Inspect fetches publication status and official artifact digests for coord.
func (p *PackumentClient) Inspect(ctx context.Context, coord purl.Coordinate) PackumentMeta {
	switch coord.Type {
	case "npm", "pypi", "cargo":
	default:
		return PackumentMeta{Status: VersionNotEvaluated, Reason: "unsupported_ecosystem"}
	}
	if coord.Version == "" {
		return PackumentMeta{Status: VersionNotEvaluated, Reason: "missing_version"}
	}
	key := coord.Type + ":" + strings.ToLower(coord.FullName()) + "@" + coord.Version
	if entry, cached := p.metaCache.Load(key); cached {
		if entry.Found {
			return entry.Value
		}
		return PackumentMeta{Status: VersionNotEvaluated, Reason: string(entry.Negative)}
	}
	if p.Offline {
		return PackumentMeta{Status: VersionNotEvaluated, Reason: "offline_mode"}
	}

	var (
		meta      PackumentMeta
		negReason cache.NegativeReason
		ok        bool
	)
	switch coord.Type {
	case "npm":
		meta, negReason, ok = p.fetchNPM(ctx, coord)
	case "pypi":
		meta, negReason, ok = p.fetchPyPI(ctx, coord)
	case "cargo":
		meta, negReason, ok = p.fetchCargo(ctx, coord)
	default:
		return PackumentMeta{Status: VersionNotEvaluated, Reason: "unsupported_ecosystem"}
	}

	if !ok {
		if negReason != cache.ReasonNone {
			p.metaCache.StoreNegative(key, negReason)
		}
		return meta
	}
	p.metaCache.StoreValue(key, meta)
	return meta
}

// VerifyIntegrity compares SBOM hashes against upstream registry digests (#516).
// When the registry lists multiple release files for one version (e.g. PyPI
// wheel + sdist), any matching digest for a shared algorithm verifies the artifact.
func VerifyIntegrity(sbomHashes []ArtifactHash, meta PackumentMeta) (IntegrityStatus, string) {
	if len(sbomHashes) == 0 {
		return IntegrityUnverifiable, "no_sbom_hash"
	}
	if !meta.Evaluated {
		if meta.Reason == string(cache.ReasonNotPublished) || meta.Reason == "unsupported_ecosystem" {
			return IntegrityUnverifiable, meta.Reason
		}
		return IntegrityNotEvaluated, meta.Reason
	}
	if len(meta.Digests) == 0 {
		return IntegrityUnverifiable, "no_registry_digest"
	}

	comparedAlgo := false
	for _, sh := range sbomHashes {
		algo := NormalizeHashAlgo(sh.Algorithm)
		wantHex := strings.ToLower(strings.TrimSpace(sh.Hex))
		if algo == "" || wantHex == "" {
			continue
		}
		for _, rh := range meta.Digests {
			if rh.Algorithm != algo {
				continue
			}
			comparedAlgo = true
			if strings.EqualFold(rh.Hex, wantHex) {
				return IntegrityVerified, algo + " matched upstream registry"
			}
		}
	}
	if comparedAlgo {
		return IntegrityMismatch, "sbom digest differs from upstream registry"
	}
	return IntegrityUnverifiable, "no_overlapping_hash_algorithm"
}

// NormalizeHashAlgo maps CycloneDX ("SHA-512") and SPDX ("SHA512") algorithm
// names into canonical lowercase names ("sha1", "sha256", "sha512").
func NormalizeHashAlgo(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	switch s {
	case "sha1":
		return "sha1"
	case "sha256":
		return "sha256"
	case "sha384":
		return "sha384"
	case "sha512":
		return "sha512"
	default:
		return ""
	}
}

// ParseSRIIntegrity decodes npm's W3C Subresource Integrity string
// ("sha512-<base64>") into a lowercase hex ArtifactHash so it can be compared
// directly with CycloneDX and SPDX hex checksums.
func ParseSRIIntegrity(sri string) (ArtifactHash, bool) {
	for _, token := range strings.Fields(strings.TrimSpace(sri)) {
		algoPart, b64Part, ok := strings.Cut(token, "-")
		if !ok {
			continue
		}
		algo := NormalizeHashAlgo(algoPart)
		if algo == "" {
			continue
		}
		// Strip optional SRI options after '?'
		if q := strings.IndexByte(b64Part, '?'); q >= 0 {
			b64Part = b64Part[:q]
		}
		rawBytes, err := base64.StdEncoding.DecodeString(b64Part)
		if err != nil {
			rawBytes, err = base64.RawStdEncoding.DecodeString(b64Part)
			if err != nil {
				continue
			}
		}
		return ArtifactHash{
			Algorithm: algo,
			Hex:       hex.EncodeToString(rawBytes),
		}, true
	}
	return ArtifactHash{}, false
}

func (p *PackumentClient) fetchNPM(ctx context.Context, c purl.Coordinate) (PackumentMeta, cache.NegativeReason, bool) {
	// Per-version endpoint: /@scope%2fname/1.2.3 or /lodash/4.17.21
	escapedPkg := url.PathEscape(c.FullName())
	endpoint := fmt.Sprintf("%s/%s/%s", strings.TrimRight(p.NPMURL, "/"), escapedPkg, url.PathEscape(c.Version))

	body, status, reason := p.getJSON(ctx, endpoint)
	if body == nil {
		if status == http.StatusNotFound {
			return PackumentMeta{Status: VersionNotEvaluated, Reason: string(cache.ReasonNotPublished)}, cache.ReasonNotPublished, false
		}
		return PackumentMeta{Status: VersionNotEvaluated, Reason: reason}, cache.ReasonNone, false
	}
	defer body.Close()

	var doc struct {
		Deprecated json.RawMessage `json:"deprecated"`
		Dist       struct {
			Shasum    string `json:"shasum"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxPackumentBody)).Decode(&doc); err != nil {
		return PackumentMeta{Status: VersionNotEvaluated, Reason: "decode_error"}, cache.ReasonNone, false
	}

	meta := PackumentMeta{Status: VersionOK, Evaluated: true}
	if msg := parseNPMDeprecated(doc.Deprecated); msg != "" {
		meta.Status = VersionDeprecated
		meta.StatusMessage = msg
	}
	if s := strings.ToLower(strings.TrimSpace(doc.Dist.Shasum)); len(s) == 40 {
		meta.Digests = append(meta.Digests, ArtifactHash{Algorithm: "sha1", Hex: s})
	}
	if h, ok := ParseSRIIntegrity(doc.Dist.Integrity); ok {
		meta.Digests = append(meta.Digests, h)
	}
	return meta, cache.ReasonNone, true
}

func parseNPMDeprecated(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil && b {
		return "deprecated upstream"
	}
	return ""
}

func (p *PackumentClient) fetchPyPI(ctx context.Context, c purl.Coordinate) (PackumentMeta, cache.NegativeReason, bool) {
	pkg := normalizePyPI(c.Name)
	endpoint := fmt.Sprintf("%s/pypi/%s/%s/json", strings.TrimRight(p.PyPIURL, "/"), url.PathEscape(pkg), url.PathEscape(c.Version))

	body, status, reason := p.getJSON(ctx, endpoint)
	if body == nil {
		if status == http.StatusNotFound {
			return PackumentMeta{Status: VersionNotEvaluated, Reason: string(cache.ReasonNotPublished)}, cache.ReasonNotPublished, false
		}
		return PackumentMeta{Status: VersionNotEvaluated, Reason: reason}, cache.ReasonNone, false
	}
	defer body.Close()

	var doc struct {
		Info struct {
			Yanked       bool   `json:"yanked"`
			YankedReason string `json:"yanked_reason"`
		} `json:"info"`
		URLs []struct {
			Yanked       bool   `json:"yanked"`
			YankedReason string `json:"yanked_reason"`
			Digests      struct {
				SHA256 string `json:"sha256"`
			} `json:"digests"`
		} `json:"urls"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxPackumentBody)).Decode(&doc); err != nil {
		return PackumentMeta{Status: VersionNotEvaluated, Reason: "decode_error"}, cache.ReasonNone, false
	}

	meta := PackumentMeta{Status: VersionOK, Evaluated: true}
	allFilesYanked := len(doc.URLs) > 0
	var fileYankReason string
	for _, u := range doc.URLs {
		if !u.Yanked {
			allFilesYanked = false
		} else if fileYankReason == "" && u.YankedReason != "" {
			fileYankReason = u.YankedReason
		}
		if d := strings.ToLower(strings.TrimSpace(u.Digests.SHA256)); len(d) == 64 {
			meta.Digests = append(meta.Digests, ArtifactHash{Algorithm: "sha256", Hex: d})
		}
	}
	if doc.Info.Yanked || allFilesYanked {
		meta.Status = VersionYanked
		meta.StatusMessage = strings.TrimSpace(doc.Info.YankedReason)
		if meta.StatusMessage == "" {
			meta.StatusMessage = strings.TrimSpace(fileYankReason)
		}
	}
	return meta, cache.ReasonNone, true
}

func (p *PackumentClient) fetchCargo(ctx context.Context, c purl.Coordinate) (PackumentMeta, cache.NegativeReason, bool) {
	endpoint := fmt.Sprintf("%s/api/v1/crates/%s/%s", strings.TrimRight(p.CargoURL, "/"), url.PathEscape(c.Name), url.PathEscape(c.Version))

	body, status, reason := p.getJSON(ctx, endpoint)
	if body == nil {
		if status == http.StatusNotFound {
			return PackumentMeta{Status: VersionNotEvaluated, Reason: string(cache.ReasonNotPublished)}, cache.ReasonNotPublished, false
		}
		return PackumentMeta{Status: VersionNotEvaluated, Reason: reason}, cache.ReasonNone, false
	}
	defer body.Close()

	var doc struct {
		Version struct {
			Yanked   bool   `json:"yanked"`
			Checksum string `json:"checksum"`
		} `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxPackumentBody)).Decode(&doc); err != nil {
		return PackumentMeta{Status: VersionNotEvaluated, Reason: "decode_error"}, cache.ReasonNone, false
	}

	meta := PackumentMeta{Status: VersionOK, Evaluated: true}
	if doc.Version.Yanked {
		meta.Status = VersionYanked
	}
	if ck := strings.ToLower(strings.TrimSpace(doc.Version.Checksum)); len(ck) == 64 {
		meta.Digests = append(meta.Digests, ArtifactHash{Algorithm: "sha256", Hex: ck})
	}
	return meta, cache.ReasonNone, true
}

func (p *PackumentClient) getJSON(ctx context.Context, endpoint string) (io.ReadCloser, int, string) {
	backoffs := []time.Duration{0, 250 * time.Millisecond}
	var lastReason string
	var lastStatus int
	for attempt, wait := range backoffs {
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, 0, "context_cancelled"
			case <-timer.C:
			}
		}
		if err := p.limiter.Wait(ctx); err != nil {
			return nil, 0, "context_cancelled"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, 0, "invalid_request"
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "bomhort-depintel-poc/0.1 (https://github.com/Shivampal157/bomhort-depintel-poc)")

		p.HTTPRequests++
		resp, err := p.httpClient.Do(req)
		if err != nil {
			lastReason = "network_error"
			continue
		}
		lastStatus = resp.StatusCode
		if resp.StatusCode == http.StatusOK {
			return resp.Body, resp.StatusCode, ""
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, resp.StatusCode, string(cache.ReasonNotPublished)
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			if resp.StatusCode == http.StatusTooManyRequests {
				lastReason = "rate_limited"
			} else {
				lastReason = "upstream_http_503"
			}
			if attempt < len(backoffs)-1 {
				continue
			}
			return nil, resp.StatusCode, lastReason
		}
		return nil, resp.StatusCode, fmt.Sprintf("upstream_http_%d", resp.StatusCode)
	}
	return nil, lastStatus, lastReason
}
