package purl

import "testing"

func TestParse(t *testing.T) {
	cases := []struct {
		raw    string
		ok     bool
		typ    string
		ns     string
		name   string
		ver    string
		distro string
	}{
		{"pkg:npm/lodash@4.17.21", true, "npm", "", "lodash", "4.17.21", ""},
		{"pkg:npm/%40angular/core@18.2.0", true, "npm", "@angular", "core", "18.2.0", ""},
		{"pkg:npm/@babel/traverse", true, "npm", "@babel", "traverse", "", ""},
		{"pkg:golang/golang.org/x/net@v0.23.0", true, "golang", "golang.org/x", "net", "v0.23.0", ""},
		{"pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.16?arch=amd64&distro=ubuntu-22.04", true, "deb", "ubuntu", "openssl", "3.0.2-0ubuntu1.16", "ubuntu-22.04"},
		{"https://example.com/not-a-purl", false, "", "", "", "", ""},
		{"pkg:npm/..@1.0.0", false, "", "", "", "", ""},
	}
	for _, tc := range cases {
		c, ok := Parse(tc.raw)
		if ok != tc.ok {
			t.Fatalf("Parse(%q) ok=%v, want %v", tc.raw, ok, tc.ok)
		}
		if !ok {
			continue
		}
		if c.Type != tc.typ || c.Namespace != tc.ns || c.Name != tc.name || c.Version != tc.ver || c.Qualifiers["distro"] != tc.distro {
			t.Errorf("Parse(%q) = %+v", tc.raw, c)
		}
	}
}
