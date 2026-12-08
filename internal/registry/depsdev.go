// Package registry fetches version intelligence, publication lifecycle, and
// artifact checksums from deps.dev and ecosystem package registries with
// definite-answer caching, rate limiting, and explicit not_evaluated states.
package registry

import (
	"bytes"
	"context"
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
	"github.com/Shivampal157/bomhort-depintel-poc/internal/semver"
)

const (
	DefaultDepsDevURL = "https://api.deps.dev"
	maxDepsDevBody    = 10 << 20
	maxBatchItems     = 5000
)

// ProvenanceLevel matches the provenance enum proposed in BOMHort #529.
type ProvenanceLevel string

const (
	ProvenanceNone         ProvenanceLevel = "none"
	ProvenanceAttested     ProvenanceLevel = "attested"
	ProvenanceSLSA         ProvenanceLevel = "slsa"
	ProvenanceNotEvaluated ProvenanceLevel = "not_evaluated"
)

// VersionIntel holds deps.dev version-level enrichment (#529).
type VersionIntel struct {
	PublishedAt *time.Time      `json:"published_at,omitempty"`
	IsDefault   bool            `json:"is_default"`
	Provenance  ProvenanceLevel `json:"provenance"`
	Evaluated   bool            `json:"evaluated"`
	Reason      string          `json:"reason,omitempty"`
}

// PackageHorizon holds the latest upstream release for a package (#509).
type PackageHorizon struct {
	LatestVersion string `json:"latest_version,omitempty"`
	Evaluated     bool   `json:"evaluated"`
	Reason        string `json:"reason,omitempty"`
}

// DepsDevKey is the normalized lookup key accepted by deps.dev v3/v3alpha.
type DepsDevKey struct {
	System  string `json:"system"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (k DepsDevKey) pkgKey() string { return k.System + ":" + k.Name }
func (k DepsDevKey) verKey() string { return k.System + ":" + k.Name + "@" + k.Version }

// ToDepsDevKey maps a PURL to deps.dev coordinates, normalizing PyPI names
// (PEP 503), NuGet casing, Maven group:artifact, and Go "v" version prefixes.
func ToDepsDevKey(c purl.Coordinate) (DepsDevKey, bool) {
	var sys, name string
	ver := strings.TrimSpace(c.Version)
	switch c.Type {
	case "npm":
		sys = "NPM"
		name = c.FullName()
	case "pypi":
		if c.Namespace != "" {
			return DepsDevKey{}, false
		}
		sys = "PYPI"
		name = normalizePyPI(c.Name)
	case "golang":
		sys = "GO"
		name = c.FullName()
		if ver != "" && !strings.HasPrefix(ver, "v") && ('0' <= ver[0] && ver[0] <= '9') {
			ver = "v" + ver
		}
	case "cargo":
		if c.Namespace != "" {
			return DepsDevKey{}, false
		}
		sys = "CARGO"
		name = c.Name
	case "nuget":
		if c.Namespace != "" {
			return DepsDevKey{}, false
		}
		sys = "NUGET"
		name = strings.ToLower(c.Name)
	case "maven":
		if c.Namespace == "" {
			return DepsDevKey{}, false
		}
		sys = "MAVEN"
		name = c.Namespace + ":" + c.Name
	default:
		return DepsDevKey{}, false
	}
	if name == "" {
		return DepsDevKey{}, false
	}
	return DepsDevKey{System: sys, Name: name, Version: ver}, true
}

func normalizePyPI(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		b.WriteRune(r)
		prevDash = false
	}
	return b.String()
}

// DepsDevClient queries deps.dev with batching, retries, and definite-only caching.
type DepsDevClient struct {
	baseURL      string
	offline      bool
	httpClient   *http.Client
	limiter      *ratelimit.Bucket
	versionCache *cache.Store[VersionIntel]
	horizonCache *cache.Store[PackageHorizon]
	HTTPRequests int
}

// NewDepsDevClient creates a deps.dev enrichment client.
func NewDepsDevClient(baseURL string, offline bool, httpClient *http.Client) *DepsDevClient {
	if baseURL == "" {
		baseURL = DefaultDepsDevURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &DepsDevClient{
		baseURL:      strings.TrimRight(baseURL, "/"),
		offline:      offline,
		httpClient:   httpClient,
		limiter:      ratelimit.NewBucket(3.0, 6),
		versionCache: cache.New[VersionIntel](6 * time.Hour),
		horizonCache: cache.New[PackageHorizon](6 * time.Hour),
	}
}

// CacheStats returns combined hits, misses, and entry counts across both caches.
func (d *DepsDevClient) CacheStats() (hits, misses, size int) {
	h1, m1, s1 := d.versionCache.Stats()
	h2, m2, s2 := d.horizonCache.Stats()
	return h1 + h2, m1 + m2, s1 + s2
}

type batchReq struct {
	Requests  []batchReqItem `json:"requests"`
	PageToken string         `json:"pageToken,omitempty"`
}

type batchReqItem struct {
	VersionKey DepsDevKey `json:"versionKey"`
}

type batchResp struct {
	Responses []struct {
		Request struct {
			VersionKey DepsDevKey `json:"versionKey"`
		} `json:"request"`
		Version *struct {
			PublishedAt     string          `json:"publishedAt"`
			IsDefault       bool            `json:"isDefault"`
			SLSAProvenances json.RawMessage `json:"slsaProvenances"`
			Attestations    json.RawMessage `json:"attestations"`
		} `json:"version"`
	} `json:"responses"`
	NextPageToken string `json:"nextPageToken"`
}

// LookupVersionsBatch resolves publication timestamp and build provenance for
// a slice of coordinates via POST /v3alpha/versionbatch (#529).
func (d *DepsDevClient) LookupVersionsBatch(ctx context.Context, coords []purl.Coordinate) map[string]VersionIntel {
	out := make(map[string]VersionIntel, len(coords))
	var pending []DepsDevKey
	seenKey := make(map[string]bool)
	purlsByVerKey := make(map[string][]string)

	for _, c := range coords {
		k, ok := ToDepsDevKey(c)
		if !ok {
			out[c.Raw] = VersionIntel{Provenance: ProvenanceNotEvaluated, Reason: "unsupported_ecosystem"}
			continue
		}
		if k.Version == "" {
			out[c.Raw] = VersionIntel{Provenance: ProvenanceNotEvaluated, Reason: "missing_version"}
			continue
		}
		vk := k.verKey()
		if entry, cached := d.versionCache.Load(vk); cached {
			if entry.Found {
				out[c.Raw] = entry.Value
			} else {
				out[c.Raw] = VersionIntel{Provenance: ProvenanceNone, Evaluated: false, Reason: string(entry.Negative)}
			}
			continue
		}
		purlsByVerKey[vk] = append(purlsByVerKey[vk], c.Raw)
		if !seenKey[vk] {
			seenKey[vk] = true
			pending = append(pending, k)
		}
	}
	if len(pending) == 0 {
		return out
	}

	if d.offline {
		for vk, raws := range purlsByVerKey {
			_ = vk
			for _, raw := range raws {
				out[raw] = VersionIntel{Provenance: ProvenanceNotEvaluated, Reason: "offline_mode"}
			}
		}
		return out
	}

	for start := 0; start < len(pending); start += maxBatchItems {
		end := start + maxBatchItems
		if end > len(pending) {
			end = len(pending)
		}
		chunk := pending[start:end]
		results, failReason := d.postVersionBatch(ctx, chunk)
		for _, k := range chunk {
			vk := k.verKey()
			if failReason != "" {
				for _, raw := range purlsByVerKey[vk] {
					out[raw] = VersionIntel{Provenance: ProvenanceNotEvaluated, Reason: failReason}
				}
				continue
			}
			res, answered := results[vk]
			if !answered {
				for _, raw := range purlsByVerKey[vk] {
					out[raw] = VersionIntel{Provenance: ProvenanceNotEvaluated, Reason: "unanswered_in_batch"}
				}
				continue
			}
			for _, raw := range purlsByVerKey[vk] {
				out[raw] = res
			}
		}
	}
	return out
}

func (d *DepsDevClient) postVersionBatch(ctx context.Context, chunk []DepsDevKey) (map[string]VersionIntel, string) {
	items := make([]batchReqItem, len(chunk))
	for i, k := range chunk {
		items[i] = batchReqItem{VersionKey: k}
	}
	resolved := make(map[string]VersionIntel, len(chunk))
	pageToken := ""

	for page := 0; page < len(chunk); page++ {
		payload, err := json.Marshal(batchReq{Requests: items, PageToken: pageToken})
		if err != nil {
			return nil, "encode_error"
		}
		resp, reason := d.doWithRetry(ctx, http.MethodPost, d.baseURL+"/v3alpha/versionbatch", payload)
		if resp == nil {
			return nil, reason
		}
		var br batchResp
		decErr := json.NewDecoder(io.LimitReader(resp.Body, maxDepsDevBody)).Decode(&br)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Sprintf("upstream_http_%d", resp.StatusCode)
			}
			return nil, "decode_error"
		}

		for _, item := range br.Responses {
			vk := item.Request.VersionKey.verKey()
			if item.Version == nil {
				d.versionCache.StoreNegative(vk, cache.ReasonNotPublished)
				resolved[vk] = VersionIntel{
					Provenance: ProvenanceNotEvaluated,
					Evaluated:  false,
					Reason:     string(cache.ReasonNotPublished),
				}
				continue
			}
			vi := VersionIntel{
				IsDefault:  item.Version.IsDefault,
				Provenance: classifyProvenance(item.Version.SLSAProvenances, item.Version.Attestations),
				Evaluated:  true,
			}
			if item.Version.PublishedAt != "" {
				if t, err := time.Parse(time.RFC3339, item.Version.PublishedAt); err == nil {
					utc := t.UTC()
					vi.PublishedAt = &utc
				}
			}
			d.versionCache.StoreValue(vk, vi)
			resolved[vk] = vi
		}

		if br.NextPageToken == "" || br.NextPageToken == pageToken {
			break
		}
		pageToken = br.NextPageToken
	}
	return resolved, ""
}

func classifyProvenance(slsaRaw, attRaw json.RawMessage) ProvenanceLevel {
	if hasNonEmptyJSONArray(slsaRaw) {
		return ProvenanceSLSA
	}
	if hasNonEmptyJSONArray(attRaw) {
		return ProvenanceAttested
	}
	return ProvenanceNone
}

func hasNonEmptyJSONArray(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return false
	}
	return len(arr) > 0
}

type pkgVersionsResp struct {
	Versions []struct {
		VersionKey struct {
			Version string `json:"version"`
		} `json:"versionKey"`
		IsDefault bool `json:"isDefault"`
	} `json:"versions"`
}

// LookupHorizon resolves the latest stable upstream version of a package via
// GET /v3/systems/{system}/packages/{name} (#509), deduplicated per package.
func (d *DepsDevClient) LookupHorizon(ctx context.Context, c purl.Coordinate) PackageHorizon {
	k, ok := ToDepsDevKey(c)
	if !ok {
		return PackageHorizon{Reason: "unsupported_ecosystem"}
	}
	pk := k.pkgKey()
	if entry, cached := d.horizonCache.Load(pk); cached {
		if entry.Found {
			return entry.Value
		}
		return PackageHorizon{Reason: string(entry.Negative)}
	}
	if d.offline {
		return PackageHorizon{Reason: "offline_mode"}
	}

	endpoint := fmt.Sprintf("%s/v3/systems/%s/packages/%s",
		d.baseURL, strings.ToLower(k.System), url.PathEscape(k.Name))
	resp, reason := d.doWithRetry(ctx, http.MethodGet, endpoint, nil)
	if resp == nil {
		return PackageHorizon{Reason: reason}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		d.horizonCache.StoreNegative(pk, cache.ReasonNotPublished)
		return PackageHorizon{Reason: string(cache.ReasonNotPublished)}
	}
	if resp.StatusCode != http.StatusOK {
		return PackageHorizon{Reason: fmt.Sprintf("upstream_http_%d", resp.StatusCode)}
	}

	var pr pkgVersionsResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDepsDevBody)).Decode(&pr); err != nil {
		return PackageHorizon{Reason: "decode_error"}
	}

	var defaultVer string
	candidates := make([]string, 0, len(pr.Versions))
	for _, v := range pr.Versions {
		ver := strings.TrimSpace(v.VersionKey.Version)
		if ver == "" {
			continue
		}
		candidates = append(candidates, ver)
		if v.IsDefault {
			if pv, ok := semver.Parse(ver); !ok || !pv.IsPrerelease() {
				defaultVer = ver
			}
		}
	}

	latest := defaultVer
	if bestStable, ok := semver.LatestStable(candidates); ok && latest == "" {
		latest = bestStable
	}
	if latest == "" {
		d.horizonCache.StoreNegative(pk, cache.ReasonNoMetadata)
		return PackageHorizon{Reason: string(cache.ReasonNoMetadata)}
	}

	h := PackageHorizon{LatestVersion: latest, Evaluated: true}
	d.horizonCache.StoreValue(pk, h)
	return h
}

func (d *DepsDevClient) doWithRetry(ctx context.Context, method, endpoint string, body []byte) (*http.Response, string) {
	backoffs := []time.Duration{0, 250 * time.Millisecond, 750 * time.Millisecond}
	var lastReason string
	for attempt, wait := range backoffs {
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, "context_cancelled"
			case <-timer.C:
			}
		}
		if err := d.limiter.Wait(ctx); err != nil {
			return nil, "context_cancelled"
		}
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
		if err != nil {
			return nil, "invalid_request"
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("User-Agent", "bomhort-depintel-poc/0.1")

		d.HTTPRequests++
		resp, err := d.httpClient.Do(req)
		if err != nil {
			lastReason = "network_error"
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests {
				lastReason = "rate_limited"
			} else {
				lastReason = "upstream_http_503"
			}
			if attempt < len(backoffs)-1 {
				continue
			}
			return nil, lastReason
		}
		return resp, ""
	}
	return nil, lastReason
}
