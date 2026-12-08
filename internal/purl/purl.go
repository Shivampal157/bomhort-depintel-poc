// Package purl parses Package URLs (pkg:type/namespace/name@version?qualifiers)
// without external dependencies.
package purl

import (
	"net/url"
	"strings"
)

// Coordinate represents the normalized fields of a Package URL.
type Coordinate struct {
	Raw        string
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
}

// FullName returns "namespace/name" when a namespace exists, otherwise "name".
func (c Coordinate) FullName() string {
	if c.Namespace == "" {
		return c.Name
	}
	return c.Namespace + "/" + c.Name
}

// Parse decodes a Package URL string. It returns false if raw lacks the pkg:
// scheme, a valid type, or a package name.
func Parse(raw string) (Coordinate, bool) {
	s := strings.TrimSpace(raw)
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return Coordinate{}, false
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}

	var quals map[string]string
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		quals = make(map[string]string)
		for _, kv := range strings.Split(rest[i+1:], "&") {
			if kv == "" {
				continue
			}
			k, v, _ := strings.Cut(kv, "=")
			if dv, err := url.QueryUnescape(v); err == nil {
				v = dv
			}
			quals[strings.ToLower(strings.TrimSpace(k))] = v
		}
		rest = rest[:i]
	}

	rest = strings.TrimLeft(rest, "/")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return Coordinate{}, false
	}
	typ := strings.ToLower(rest[:slash])
	pathAndVer := rest[slash+1:]

	var version string
	// For scoped npm packages ("@scope/pkg" without a version), a leading '@'
	// at index 0 is part of the scope rather than a version separator.
	if at := strings.LastIndexByte(pathAndVer, '@'); at > 0 {
		rawVer := pathAndVer[at+1:]
		pathAndVer = pathAndVer[:at]
		dv, err := url.PathUnescape(rawVer)
		if err != nil {
			return Coordinate{}, false
		}
		version = strings.TrimSpace(dv)
	}

	decodedPath, err := url.PathUnescape(pathAndVer)
	if err != nil {
		return Coordinate{}, false
	}
	decodedPath = strings.Trim(decodedPath, "/")
	if decodedPath == "" || strings.Contains(decodedPath, "..") {
		return Coordinate{}, false
	}

	var namespace, name string
	if lastSlash := strings.LastIndexByte(decodedPath, '/'); lastSlash >= 0 {
		namespace = decodedPath[:lastSlash]
		name = decodedPath[lastSlash+1:]
	} else {
		name = decodedPath
	}
	if name == "" {
		return Coordinate{}, false
	}

	return Coordinate{
		Raw:        s,
		Type:       typ,
		Namespace:  namespace,
		Name:       name,
		Version:    version,
		Qualifiers: quals,
	}, true
}
