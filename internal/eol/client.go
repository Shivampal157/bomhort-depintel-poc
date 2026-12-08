// Package eol evaluates component lifecycle status against endoflife.date
// (BOMHort #510), supporting both live HTTPS lookups and local file:// mirrors
// for air-gapped clusters.
package eol

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/cache"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/purl"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/ratelimit"
)

//go:embed products.json
var defaultProductsJSON []byte

const (
	DefaultFeedURL  = "https://endoflife.date"
	maxResponseSize = 4 << 20
)

// Status matches the lifecycle states proposed in BOMHort #510 plus explicit
// not_evaluated reporting for offline or failed lookups.
type Status string

const (
	StatusSupported    Status = "supported"
	StatusSecurityOnly Status = "security-only"
	StatusEOL          Status = "eol"
	StatusUnknown      Status = "unknown"
	StatusNotEvaluated Status = "not_evaluated"
)

// Result describes the lifecycle evaluation of one component.
type Result struct {
	Product       string `json:"product,omitempty"`
	Cycle         string `json:"cycle,omitempty"`
	Status        Status `json:"eol_status"`
	EOLDate       string `json:"eol_date,omitempty"`
	SupportEnd    string `json:"support_end,omitempty"`
	LatestInCycle string `json:"latest_in_cycle,omitempty"`
	LTS           bool   `json:"lts,omitempty"`
	DaysUntilEOL  *int   `json:"days_until_eol,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// ProductRule maps a PURL pattern to an endoflife.date product and extracts
// the release cycle from either the package version or its distro qualifier.
type ProductRule struct {
	PURLType   string `json:"purl_type"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name,omitempty"`
	Product    string `json:"product"`
	Source     string `json:"source"` // "version" or "distro"
	CycleRegex string `json:"cycle_regex"`
	re         *regexp.Regexp
}

// FlexDate handles endoflife.date's polymorphic lifecycle fields, which are
// encoded either as a boolean (false = still active, true = already ended) or
// as a "YYYY-MM-DD" ISO date string.
type FlexDate struct {
	IsBool bool
	Flag   bool
	Date   string
}

func (f *FlexDate) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" || trimmed == "" {
		return nil
	}
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		f.IsBool = true
		f.Flag = b
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		f.Date = strings.TrimSpace(s)
		return nil
	}
	return fmt.Errorf("unexpected FlexDate value: %s", trimmed)
}

// HasEnded reports whether this lifecycle milestone has passed as of ref.
func (f FlexDate) HasEnded(ref time.Time) (ended bool, dateStr string, daysLeft *int) {
	if f.IsBool {
		return f.Flag, "", nil
	}
	if f.Date == "" {
		return false, "", nil
	}
	t, err := time.Parse("2006-01-02", f.Date)
	if err != nil {
		return false, f.Date, nil
	}
	refDay := time.Date(ref.Year(), ref.Month(), ref.Day(), 0, 0, 0, 0, time.UTC)
	days := int(t.Sub(refDay).Hours() / 24)
	return refDay.After(t), f.Date, &days
}

// FlexLTS handles endoflife.date's "lts" field, which can be bool or a date string.
type FlexLTS bool

func (f *FlexLTS) UnmarshalJSON(data []byte) error {
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		*f = FlexLTS(b)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = FlexLTS(strings.TrimSpace(s) != "")
		return nil
	}
	*f = false
	return nil
}

type cycleRecord struct {
	Cycle   string   `json:"cycle"`
	EOL     FlexDate `json:"eol"`
	Support FlexDate `json:"support"`
	Latest  string   `json:"latest"`
	LTS     FlexLTS  `json:"lts"`
}

// Client evaluates component EOL status with caching and air-gapped mirror support.
type Client struct {
	feedURL    string
	offline    bool
	httpClient *http.Client
	limiter    *ratelimit.Bucket
	rules      []ProductRule
	cache      *cache.Store[[]cycleRecord]
	Now        func() time.Time
}

// NewClient constructs an EOL client. If feedURL is empty, DefaultFeedURL is used.
func NewClient(feedURL string, offline bool, httpClient *http.Client) (*Client, error) {
	rules, err := ParseRules(defaultProductsJSON)
	if err != nil {
		return nil, err
	}
	if feedURL == "" {
		feedURL = DefaultFeedURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 12 * time.Second}
	}
	return &Client{
		feedURL:    strings.TrimRight(feedURL, "/"),
		offline:    offline,
		httpClient: httpClient,
		limiter:    ratelimit.NewBucket(4.0, 8),
		rules:      rules,
		cache:      cache.New[[]cycleRecord](12 * time.Hour),
		Now:        func() time.Time { return time.Now().UTC() },
	}, nil
}

// ParseRules compiles a JSON product mapping table.
func ParseRules(raw []byte) ([]ProductRule, error) {
	var rules []ProductRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, fmt.Errorf("decoding eol product rules: %w", err)
	}
	for i := range rules {
		re, err := regexp.Compile(rules[i].CycleRegex)
		if err != nil {
			return nil, fmt.Errorf("rule %d (%s): invalid cycle_regex %q: %w", i, rules[i].Product, rules[i].CycleRegex, err)
		}
		rules[i].re = re
	}
	return rules, nil
}

// CacheStats returns hits, misses, and entry counts for the product cycle cache.
func (c *Client) CacheStats() (hits, misses, size int) {
	return c.cache.Stats()
}

// Evaluate checks whether coord matches a tracked runtime, framework, or OS
// distro and returns its lifecycle status. Components not covered by the
// product table return StatusUnknown (no lifecycle feed exists for arbitrary
// utility libraries).
func (c *Client) Evaluate(ctx context.Context, coord purl.Coordinate) Result {
	product, cycle, matched := c.matchRule(coord)
	if !matched {
		return Result{Status: StatusUnknown}
	}
	if cycle == "" {
		return Result{Product: product, Status: StatusUnknown, Reason: "unextractable_cycle"}
	}

	cycles, reason, ok := c.loadProduct(ctx, product)
	if !ok {
		if reason == string(cache.ReasonNotPublished) {
			return Result{Product: product, Cycle: cycle, Status: StatusUnknown, Reason: reason}
		}
		return Result{Product: product, Cycle: cycle, Status: StatusNotEvaluated, Reason: reason}
	}

	rec, found := findCycle(cycles, cycle)
	if !found {
		return Result{Product: product, Cycle: cycle, Status: StatusUnknown, Reason: "unlisted_cycle"}
	}

	now := c.Now()
	eolEnded, eolDate, daysLeft := rec.EOL.HasEnded(now)
	supEnded, supDate, _ := rec.Support.HasEnded(now)

	status := StatusSupported
	switch {
	case eolEnded:
		status = StatusEOL
	case supEnded:
		status = StatusSecurityOnly
	}

	return Result{
		Product:       product,
		Cycle:         rec.Cycle,
		Status:        status,
		EOLDate:       eolDate,
		SupportEnd:    supDate,
		LatestInCycle: rec.Latest,
		LTS:           bool(rec.LTS),
		DaysUntilEOL:  daysLeft,
	}
}

func (c *Client) matchRule(coord purl.Coordinate) (product, cycle string, ok bool) {
	for _, r := range c.rules {
		if !strings.EqualFold(r.PURLType, coord.Type) {
			continue
		}
		if r.Namespace != "" && !strings.EqualFold(r.Namespace, coord.Namespace) {
			continue
		}
		if r.Name != "" && !strings.EqualFold(r.Name, coord.Name) {
			continue
		}
		var input string
		if r.Source == "distro" {
			input = coord.Qualifiers["distro"]
		} else {
			input = coord.Version
		}
		if input == "" {
			return r.Product, "", true
		}
		m := r.re.FindStringSubmatch(input)
		if len(m) < 2 {
			return r.Product, "", true
		}
		return r.Product, m[1], true
	}
	return "", "", false
}

func findCycle(cycles []cycleRecord, want string) (cycleRecord, bool) {
	for _, cy := range cycles {
		if strings.EqualFold(cy.Cycle, want) {
			return cy, true
		}
	}
	// OpenSSL 1.1.1w extracts "1.1.1", while Debian/Ubuntu match exact cycle;
	// if a rule extracted X.Y.Z and endoflife tracks X.Y, try trimming patch.
	if idx := strings.LastIndexByte(want, '.'); idx > 0 && strings.Count(want, ".") >= 2 {
		short := want[:idx]
		for _, cy := range cycles {
			if strings.EqualFold(cy.Cycle, short) {
				return cy, true
			}
		}
	}
	return cycleRecord{}, false
}

func (c *Client) loadProduct(ctx context.Context, product string) ([]cycleRecord, string, bool) {
	if entry, found := c.cache.Load(product); found {
		if !entry.Found {
			return nil, string(entry.Negative), false
		}
		return entry.Value, "", true
	}

	if strings.HasPrefix(c.feedURL, "file://") {
		cycles, reason, err := readLocalMirror(c.feedURL, product)
		if err != nil {
			if reason == cache.ReasonNotPublished {
				c.cache.StoreNegative(product, reason)
			}
			return nil, string(reason), false
		}
		c.cache.StoreValue(product, cycles)
		return cycles, "", true
	}

	if c.offline {
		return nil, "offline_mode", false
	}

	if err := c.limiter.Wait(ctx); err != nil {
		return nil, "context_cancelled", false
	}

	endpoint := fmt.Sprintf("%s/api/%s.json", c.feedURL, url.PathEscape(product))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "invalid_request", false
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-depintel-poc/0.1")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "network_error", false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		c.cache.StoreNegative(product, cache.ReasonNotPublished)
		return nil, string(cache.ReasonNotPublished), false
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, "rate_limited", false
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("upstream_http_%d", resp.StatusCode), false
	}

	var cycles []cycleRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&cycles); err != nil {
		return nil, "decode_error", false
	}
	c.cache.StoreValue(product, cycles)
	return cycles, "", true
}

func readLocalMirror(feedURL, product string) ([]cycleRecord, cache.NegativeReason, error) {
	u, err := url.Parse(feedURL)
	if err != nil {
		return nil, "invalid_mirror_url", err
	}
	dir := filepath.FromSlash(strings.TrimPrefix(u.Path, "/"))
	if u.Host != "" {
		dir = filepath.Join(u.Host, dir)
	}
	if strings.HasPrefix(u.Path, "/") && filepath.VolumeName(dir) == "" {
		dir = u.Path
	}
	target := filepath.Join(dir, product+".json")
	f, err := os.Open(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, cache.ReasonNotPublished, err
		}
		return nil, "mirror_io_error", err
	}
	defer f.Close()

	var cycles []cycleRecord
	if err := json.NewDecoder(io.LimitReader(f, maxResponseSize)).Decode(&cycles); err != nil {
		return nil, "decode_error", err
	}
	return cycles, cache.ReasonNone, nil
}
