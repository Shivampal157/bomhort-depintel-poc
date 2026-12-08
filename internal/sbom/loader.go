// Package sbom extracts component PURLs, versions, and declared checksums from
// CycloneDX (1.4-1.6) and SPDX (2.3) JSON documents.
package sbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Shivampal157/bomhort-depintel-poc/internal/registry"
)

// Component is one extracted package from an SBOM document.
type Component struct {
	Name    string                  `json:"name"`
	Version string                  `json:"version"`
	PURL    string                  `json:"purl"`
	Hashes  []registry.ArtifactHash `json:"hashes,omitempty"`
}

// Document holds the extracted components and detected SBOM format.
type Document struct {
	Format     string      `json:"format"`
	Components []Component `json:"components"`
}

// LoadFile reads and parses a CycloneDX or SPDX JSON SBOM from path.
func LoadFile(path string) (*Document, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse detects CycloneDX vs SPDX JSON and extracts package components.
func Parse(raw []byte) (*Document, error) {
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &probe); err != nil {
		return nil, fmt.Errorf("invalid SBOM JSON: %w", err)
	}
	switch {
	case strings.EqualFold(probe.BOMFormat, "CycloneDX"):
		return parseCycloneDX(raw)
	case strings.HasPrefix(strings.ToUpper(probe.SPDXVersion), "SPDX-"):
		return parseSPDX(raw)
	default:
		return nil, fmt.Errorf("unrecognized SBOM format (expected CycloneDX or SPDX JSON)")
	}
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Hashes     []cdxHash      `json:"hashes"`
	Components []cdxComponent `json:"components"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

func parseCycloneDX(raw []byte) (*Document, error) {
	var doc struct {
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component *cdxComponent `json:"component"`
		} `json:"metadata"`
		Components []cdxComponent `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsing CycloneDX JSON: %w", err)
	}

	// Flatten breadth-first so top-level indices stay stable while nested
	// components (e.g. cyclonedx-npm trees) are retained.
	queue := make([]cdxComponent, 0, len(doc.Components))
	queue = append(queue, doc.Components...)
	if doc.Metadata.Component != nil && len(doc.Metadata.Component.Components) > 0 {
		queue = append(queue, doc.Metadata.Component.Components...)
	}

	var comps []Component
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if len(cur.Components) > 0 {
			queue = append(queue, cur.Components...)
		}
		if strings.EqualFold(cur.Type, "file") {
			continue
		}
		if strings.TrimSpace(cur.PURL) == "" {
			continue
		}
		name := strings.TrimSpace(cur.Name)
		if g := strings.TrimSpace(cur.Group); g != "" {
			name = g + "/" + name
		}
		var hashes []registry.ArtifactHash
		for _, h := range cur.Hashes {
			if algo := registry.NormalizeHashAlgo(h.Alg); algo != "" && strings.TrimSpace(h.Content) != "" {
				hashes = append(hashes, registry.ArtifactHash{
					Algorithm: algo,
					Hex:       strings.ToLower(strings.TrimSpace(h.Content)),
				})
			}
		}
		comps = append(comps, Component{
			Name:    name,
			Version: strings.TrimSpace(cur.Version),
			PURL:    strings.TrimSpace(cur.PURL),
			Hashes:  hashes,
		})
	}
	format := "CycloneDX"
	if doc.SpecVersion != "" {
		format += " " + doc.SpecVersion
	}
	return &Document{Format: format, Components: comps}, nil
}

func parseSPDX(raw []byte) (*Document, error) {
	var doc struct {
		SPDXVersion string `json:"spdxVersion"`
		Packages    []struct {
			Name        string `json:"name"`
			VersionInfo string `json:"versionInfo"`
			Checksums   []struct {
				Algorithm     string `json:"algorithm"`
				ChecksumValue string `json:"checksumValue"`
			} `json:"checksums"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parsing SPDX JSON: %w", err)
	}

	var comps []Component
	for _, pkg := range doc.Packages {
		var pkgPURL string
		for _, ref := range pkg.ExternalRefs {
			if ref.ReferenceType == "purl" && strings.TrimSpace(ref.ReferenceLocator) != "" {
				pkgPURL = strings.TrimSpace(ref.ReferenceLocator)
				break
			}
		}
		if pkgPURL == "" {
			continue
		}
		var hashes []registry.ArtifactHash
		for _, ck := range pkg.Checksums {
			if algo := registry.NormalizeHashAlgo(ck.Algorithm); algo != "" && strings.TrimSpace(ck.ChecksumValue) != "" {
				hashes = append(hashes, registry.ArtifactHash{
					Algorithm: algo,
					Hex:       strings.ToLower(strings.TrimSpace(ck.ChecksumValue)),
				})
			}
		}
		comps = append(comps, Component{
			Name:    strings.TrimSpace(pkg.Name),
			Version: strings.TrimSpace(pkg.VersionInfo),
			PURL:    pkgPURL,
			Hashes:  hashes,
		})
	}
	return &Document{Format: doc.SPDXVersion, Components: comps}, nil
}
