package main

import "testing"

func TestMinimizeDropsQualifiersAndSubpathOnly(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1#sub/path": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
		"pkg:deb/debian/curl@7.74.0?arch=amd64&distro=debian-11#a":      "pkg:deb/debian/curl@7.74.0",
		"  pkg:npm/%40angular/core@12.0.0  ":                            "pkg:npm/%40angular/core@12.0.0",
		"pkg:golang/github.com/gin-gonic/gin@v1.6.0":                    "pkg:golang/github.com/gin-gonic/gin@v1.6.0", // the v is kept: the service accepts it
	} {
		if got := minimize(in); got != want {
			t.Errorf("minimize(%q) = %q, want %q", in, got, want)
		}
	}
}

// What Sonatype echoes is not what was asked: these are the rewrites seen from the real service. All of them must give the same key.
func TestCanonIgnoresWhatSonatypeRewritesInTheAnswer(t *testing.T) {
	same := [][]string{
		{"pkg:golang/github.com/gin-gonic/gin@1.6.0", "pkg:golang/github.com/gin-gonic/gin@v1.6.0", "PKG:golang/github.com/Gin-Gonic/gin@V1.6.0"},
		{"pkg:npm/@angular/core@12.0.0", "pkg:npm/%40angular/core@12.0.0"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1#x"},
	}
	for _, g := range same {
		for _, p := range g[1:] {
			if canon(p) != canon(g[0]) {
				t.Errorf("canon(%q) = %q differs from canon(%q) = %q", p, canon(p), g[0], canon(g[0]))
			}
		}
	}
	if canon("pkg:npm/lodash@4.17.20") == canon("pkg:npm/lodash@4.17.21") {
		t.Error("different versions are different packages")
	}
	if canon("pkg:golang/x/y@v1.0.0") == canon("pkg:golang/x/y@vendor") {
		t.Error("only a v before a digit is dropped")
	}
}

func TestHasVersionSeesTheVersionAndNotTheScope(t *testing.T) {
	for p, want := range map[string]bool{
		"pkg:npm/lodash@4.17.20": true, "pkg:npm/lodash": false, "": false,
		"pkg:npm/@angular/core": false, "pkg:npm/%40angular/core": false, "pkg:npm/@angular/core@12.0.0": true, "pkg:npm/%40angular/core@12.0.0": true,
		"pkg:maven/g/a@1.0?type=jar": true, "pkg:maven/g/a?x=y@z": false,
	} {
		if got := hasVersion(p); got != want {
			t.Errorf("hasVersion(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestPurlType(t *testing.T) {
	for p, want := range map[string]string{"pkg:npm/x@1": "npm", "PKG:Maven/g/a@1": "maven", "pkg:deb/debian/curl@7": "deb", "npm/x@1": "", "": ""} {
		if got := purlType(p); got != want {
			t.Errorf("purlType(%q) = %q, want %q", p, got, want)
		}
	}
}
