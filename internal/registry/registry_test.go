package registry

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/purl"
)

func TestParseSRIIntegrityAndVerify(t *testing.T) {
	payload := []byte("sample tarball bytes")
	sum := sha512.Sum512(payload)
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	wantHex := hex.EncodeToString(sum[:])

	h, ok := ParseSRIIntegrity(sri)
	if !ok || h.Algorithm != "sha512" || h.Hex != wantHex {
		t.Fatalf("ParseSRIIntegrity = %+v (ok=%v), want sha512:%s", h, ok, wantHex)
	}

	meta := PackumentMeta{Status: VersionOK, Digests: []ArtifactHash{h}, Evaluated: true}
	if st, _ := VerifyIntegrity([]ArtifactHash{{Algorithm: "SHA-512", Hex: wantHex}}, meta); st != IntegrityVerified {
		t.Errorf("expected verified, got %s", st)
	}
	if st, _ := VerifyIntegrity([]ArtifactHash{{Algorithm: "SHA-512", Hex: "deadbeef"}}, meta); st != IntegrityMismatch {
		t.Errorf("expected mismatch, got %s", st)
	}
}

func TestTransient503RecoversWithoutCachePoisoning(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"deprecated":"use undici instead","dist":{"shasum":"0123456789abcdef0123456789abcdef01234567"}}`))
	}))
	defer srv.Close()

	cli := NewPackumentClient(false, srv.Client())
	cli.NPMURL = srv.URL

	c, _ := purl.Parse("pkg:npm/request@2.88.2")

	// First Inspect sees two 503s (exhausts retry budget) and must NOT poison cache.
	first := cli.Inspect(context.Background(), c)
	if first.Evaluated || first.Status != VersionNotEvaluated {
		t.Fatalf("first call after 503s = %+v, want not_evaluated", first)
	}

	// Second Inspect hits call #3 -> 200 OK and resolves deprecated status.
	second := cli.Inspect(context.Background(), c)
	if !second.Evaluated || second.Status != VersionDeprecated {
		t.Fatalf("second call = %+v, want deprecated after recovery", second)
	}
}
