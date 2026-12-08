package eol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/purl"
)

func TestEvaluatePolymorphicEOLFields(t *testing.T) {
	// endoflife.date mixes boolean and "YYYY-MM-DD" values in eol and support.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/django.json":
			_, _ = w.Write([]byte(`[
				{"cycle":"5.1","support":"2025-04-01","eol":"2025-12-01","latest":"5.1.3","lts":false},
				{"cycle":"4.2","support":"2024-04-01","eol":"2026-04-01","latest":"4.2.16","lts":true},
				{"cycle":"3.2","support":"2022-04-01","eol":"2024-04-01","latest":"3.2.25","lts":true}
			]`))
		case "/api/debian.json":
			_, _ = w.Write([]byte(`[
				{"cycle":"12","support":false,"eol":"2026-06-10","latest":"12.8","lts":false},
				{"cycle":"10","support":true,"eol":"2022-09-10","latest":"10.13","lts":true}
			]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, err := NewClient(srv.URL, false, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	cli.Now = func() time.Time { return time.Date(2025, 1, 15, 0, 0, 0, 0, time.UTC) }

	// 3.2 -> past EOL
	c1, _ := purl.Parse("pkg:pypi/django@3.2.25")
	if res := cli.Evaluate(context.Background(), c1); res.Status != StatusEOL {
		t.Errorf("django 3.2 = %+v, want eol", res)
	}
	// 4.2 -> active support ended 2024-04-01, security support until 2026-04-01
	c2, _ := purl.Parse("pkg:pypi/django@4.2.10")
	if res := cli.Evaluate(context.Background(), c2); res.Status != StatusSecurityOnly {
		t.Errorf("django 4.2 = %+v, want security-only", res)
	}
	// 5.1 -> fully supported
	c3, _ := purl.Parse("pkg:pypi/django@5.1.1")
	if res := cli.Evaluate(context.Background(), c3); res.Status != StatusSupported {
		t.Errorf("django 5.1 = %+v, want supported", res)
	}
	// Distro qualifier extraction for Debian 10 container package
	c4, _ := purl.Parse("pkg:deb/debian/libc6@2.28-10?distro=debian-10")
	if res := cli.Evaluate(context.Background(), c4); res.Status != StatusEOL || res.Product != "debian" {
		t.Errorf("debian 10 = %+v, want debian eol", res)
	}
}

func TestOfflineAndFileMirror(t *testing.T) {
	c, _ := purl.Parse("pkg:pypi/django@3.2.25")

	// Pure offline without mirror reports explicit not_evaluated, never supported.
	offCli, err := NewClient("", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := offCli.Evaluate(context.Background(), c); res.Status != StatusNotEvaluated {
		t.Fatalf("offline status = %+v, want not_evaluated", res)
	}

	// Local file:// mirror works while air-gapped.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "django.json"),
		[]byte(`[{"cycle":"3.2","support":true,"eol":"2024-04-01","latest":"3.2.25","lts":true}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	mirrorURL := "file:///" + filepath.ToSlash(dir)
	mirrorCli, err := NewClient(mirrorURL, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	mirrorCli.Now = func() time.Time { return time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC) }
	if res := mirrorCli.Evaluate(context.Background(), c); res.Status != StatusEOL {
		t.Fatalf("mirror status = %+v, want eol", res)
	}
}
