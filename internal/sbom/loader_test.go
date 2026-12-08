package sbom

import "testing"

func TestParseNestedCycloneDXAndSPDX(t *testing.T) {
	cdx := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{
				"type": "library",
				"name": "express",
				"version": "4.18.2",
				"purl": "pkg:npm/express@4.18.2",
				"components": [
					{"type": "library", "name": "qs", "version": "6.11.0", "purl": "pkg:npm/qs@6.11.0"},
					{"type": "file", "name": "index.js", "purl": "pkg:generic/index.js"}
				]
			}
		]
	}`)
	doc, err := Parse(cdx)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 || doc.Components[0].Name != "express" || doc.Components[1].Name != "qs" {
		t.Fatalf("CycloneDX components = %+v, want [express, qs]", doc.Components)
	}

	spdx := []byte(`{
		"spdxVersion": "SPDX-2.3",
		"packages": [{
			"name": "requests",
			"versionInfo": "2.31.0",
			"checksums": [{"algorithm": "SHA256", "checksumValue": "abcd"}],
			"externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/requests@2.31.0"}]
		}]
	}`)
	sdoc, err := Parse(spdx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sdoc.Components) != 1 || len(sdoc.Components[0].Hashes) != 1 || sdoc.Components[0].Hashes[0].Algorithm != "sha256" {
		t.Fatalf("SPDX parsed = %+v", sdoc)
	}
}
