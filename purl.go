package main

import (
	"net/url"
	"strings"
)

// defaultPURLTypes are the package types Dependency-Track's OSS Index analyzer asks about (its SUPPORTED_PURL_TYPES). It is Dependency-Track's
// list, not one enumerated against Sonatype: a type outside it is not sent (it would cost a request and, for a type OSS Index does not
// know, answer nothing), and ANALYZER_PURL_TYPES replaces it.
var defaultPURLTypes = []string{"cargo", "cocoapods", "composer", "conan", "conda", "cran", "gem", "golang", "maven", "npm", "nuget", "pypi", "rpm", "swift"}

// minimize is the coordinate sent to Sonatype: the package URL without its qualifiers (?type=jar) and its subpath (#path). OSS Index matches
// the version it is given exactly, so a component whose package URL carries a qualifier gets no vulnerabilities at all (checked against the
// real service: log4j-core 2.14.1 has 7, the same with ?type=jar has 0). Dependency-Track does the same.
func minimize(purl string) string {
	s := strings.TrimSpace(purl)
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		s = s[:i]
	}
	return s
}

// canon is the key under which a package is remembered and an answer is matched to it. Sonatype rewrites the coordinate it echoes (a request
// for gin@1.6.0 is answered as gin@v1.6.0; @angular/core as %40angular/core), so the key ignores case, percent-encoding, qualifiers, the
// subpath, and a v before the first digit of the version.
func canon(purl string) string {
	s := minimize(purl)
	if d, err := url.PathUnescape(s); err == nil {
		s = d
	}
	s = strings.ToLower(s)
	if i := strings.LastIndexByte(s, '@'); i >= 0 && i+2 < len(s) && s[i+1] == 'v' && s[i+2] >= '0' && s[i+2] <= '9' {
		s = s[:i+1] + s[i+2:]
	}
	return s
}

// hasVersion says whether a package URL names a version: an @ after the last / (the @ of an npm scope comes before it).
func hasVersion(purl string) bool {
	s := canon(purl)
	return strings.LastIndexByte(s, '@') > strings.LastIndexByte(s, '/')
}

// purlType is the type of a package URL (pkg:npm/... is npm), or "" for something that is not one.
func purlType(purl string) string {
	s := strings.ToLower(strings.TrimSpace(purl))
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return ""
	}
	t, _, _ := strings.Cut(rest, "/")
	return t
}
