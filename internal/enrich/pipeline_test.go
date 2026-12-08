package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/eol"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/registry"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/sbom"
	"github.com/Shivampal157/bomhort-depintel-poc/internal/semver"
)

func TestPipelineEndToEndAndDeduplication(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v3alpha/versionbatch", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"responses": [
				{
					"request": {"versionKey": {"system": "PYPI", "name": "django", "version": "3.2.25"}},
					"version": {"publishedAt": "2024-03-04T12:00:00Z", "isDefault": false, "slsaProvenances": [], "attestations": []}
				},
				{
					"request": {"versionKey": {"system": "NPM", "name": "sigstore", "version": "3.0.0"}},
					"version": {"publishedAt": "2026-12-05T10:00:00Z", "isDefault": true, "slsaProvenances": [{"sourceRepository":"github.com/sigstore/sigstore-js"}]}
				}
			]
		}`))
	})
	mux.HandleFunc("GET /v3/systems/pypi/packages/django", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"versions":[{"versionKey":{"version":"3.2.25"}},{"versionKey":{"version":"5.1.4"},"isDefault":true}]}`))
	})
	mux.HandleFunc("GET /v3/systems/npm/packages/sigstore", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"versions":[{"versionKey":{"version":"3.0.0"},"isDefault":true}]}`))
	})
	mux.HandleFunc("GET /pypi/django/3.2.25/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"info":{"yanked":false},"urls":[{"yanked":false,"digests":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}]}`))
	})
	mux.HandleFunc("GET /sigstore/3.0.0", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"dist":{"shasum":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}`))
	})
	mux.HandleFunc("GET /api/django.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"cycle":"3.2","support":true,"eol":"2024-04-01","latest":"3.2.25","lts":true}]`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	pipe, err := NewPipeline(Options{
		DepsDevURL:   srv.URL,
		EOLFeedURL:   srv.URL,
		CooldownDays: 7,
		HTTPClient:   srv.Client(),
		Now:          func() time.Time { return time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	pipe.Packument().NPMURL = srv.URL
	pipe.Packument().PyPIURL = srv.URL

	// Include duplicate django component to verify cache deduplication.
	doc := &sbom.Document{
		Format: "CycloneDX 1.5",
		Components: []sbom.Component{
			{
				Name: "django", Version: "3.2.25", PURL: "pkg:pypi/django@3.2.25",
				Hashes: []registry.ArtifactHash{{Algorithm: "sha256", Hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},
			},
			{
				Name: "sigstore", Version: "3.0.0", PURL: "pkg:npm/sigstore@3.0.0",
			},
			{
				Name: "django-dup", Version: "3.2.25", PURL: "pkg:pypi/django@3.2.25",
			},
		},
	}

	rep := pipe.Run(context.Background(), doc)
	if len(rep.Components) != 3 {
		t.Fatalf("len(components) = %d, want 3", len(rep.Components))
	}
	dj := rep.Components[0]
	if dj.VersionDistance != semver.DistanceMajor || dj.EOL.Status != eol.StatusEOL || dj.Integrity != registry.IntegrityVerified {
		t.Errorf("django report = %+v", dj)
	}
	sg := rep.Components[1]
	if sg.Provenance != registry.ProvenanceSLSA || !sg.CooldownFlagged {
		t.Errorf("sigstore report = %+v", sg)
	}
	if rep.Summary.CacheHits == 0 {
		t.Errorf("expected cache hits for duplicate component, got 0")
	}
}
