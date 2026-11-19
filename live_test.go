//go:build live

package main

import (
	"context"
	"os"
	"testing"
	"time"

	analyzerv1 "github.com/rampart-aspm/sonatype-analyzer/api/analyzer/v1"
)

// TestLiveSonatype asks the real service about packages whose answers are known, with the package URL forms that real SBOMs have:
// lodash 4.17.20 (a command injection, CVE-2021-23337), log4j-core 2.14.1 written with a qualifier (Log4Shell, CVE-2021-44228; with the
// qualifier OSS Index itself answers "none"), gin 1.6.0 written without the v that Go versions have, and @angular/core written with an
// unencoded scope (Sonatype answers it percent-encoded). It runs only with the live tag and a token file, and spends a few requests of
// your quota:
//
//	SONATYPE_TOKEN_FILE=/path/to/token go test -tags live -run TestLiveSonatype -v ./...
//
// SONATYPE_BASE_URL, SONATYPE_AUTH (auto, bearer or basic) and SONATYPE_USERNAME select the service; the defaults are Sonatype Guide and auto.
func TestLiveSonatype(t *testing.T) {
	path := os.Getenv("SONATYPE_TOKEN_FILE")
	if path == "" {
		t.Skip("SONATYPE_TOKEN_FILE is not set")
	}
	m := map[string]string{"OSSINDEX_TOKEN_FILE": path, "OSSINDEX_AUTH": os.Getenv("SONATYPE_AUTH"), "OSSINDEX_BASE_URL": os.Getenv("SONATYPE_BASE_URL"), "OSSINDEX_USERNAME": os.Getenv("SONATYPE_USERNAME")}
	cfg, err := loadConfig(func(k string) string { return m[k] }, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(newOSSIndex(cfg), cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := s.Analyze(ctx, &analyzerv1.AnalyzeRequest{ScanId: "live", Components: []*analyzerv1.Component{
		{Ref: "lodash", Purl: "pkg:npm/lodash@4.17.20"},
		{Ref: "log4j", Purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"},
		{Ref: "gin", Purl: "pkg:golang/github.com/gin-gonic/gin@1.6.0"},
		{Ref: "angular", Purl: "pkg:npm/@angular/core@12.0.0"},
		{Ref: "nover", Name: "nover"},
		{Ref: "deb", Purl: "pkg:deb/debian/openssl@1.1.1"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	byRef := map[string]map[string]*analyzerv1.Finding{}
	for _, f := range resp.Findings {
		if byRef[f.AffectedComponentRef] == nil {
			byRef[f.AffectedComponentRef] = map[string]*analyzerv1.Finding{}
		}
		byRef[f.AffectedComponentRef][f.VulnerabilityId] = f
	}
	for ref, id := range map[string]string{"lodash": "CVE-2021-23337", "log4j": "CVE-2021-44228"} {
		f := byRef[ref][id]
		if f == nil {
			t.Errorf("%s: %s is not among its %d findings", ref, id, len(byRef[ref]))
			continue
		}
		t.Logf("%s: %s %s, cvss %.1f, cwes %v", ref, id, f.Severity, f.CvssScore, f.Cwes)
	}
	if f := byRef["lodash"]["CVE-2021-23337"]; f != nil && (f.Severity != "HIGH" || f.CvssScore < 7) {
		t.Errorf("lodash: %+v", f)
	}
	if f := byRef["log4j"]["CVE-2021-44228"]; f != nil && f.Severity != "CRITICAL" {
		t.Errorf("log4j (Log4Shell) should be critical: %+v", f)
	}
	for _, ref := range []string{"gin", "angular"} {
		if len(byRef[ref]) == 0 {
			t.Errorf("%s: no findings; an answer Sonatype rewrote was not matched to the component", ref)
		} else {
			t.Logf("%s: %d findings", ref, len(byRef[ref]))
		}
	}
	if len(byRef["nover"])+len(byRef["deb"]) != 0 {
		t.Errorf("a component with no version, and a type that is not asked about, are not looked up: %v", byRef)
	}
	mt := resp.ExecutionMetrics
	t.Logf("metrics: %v", mt)
	if mt["components_skipped"] != "1" || mt["components_unsupported"] != "1" || mt["packages_unanswered"] != "0" || mt["sonatype_requests"] != "1" {
		t.Errorf("metrics: %v", mt)
	}
	h, _ := s.HealthCheck(ctx, &analyzerv1.HealthCheckRequest{})
	if h.Status != analyzerv1.HealthCheckResponse_SERVING {
		t.Fatalf("health after a good call: %+v", h)
	}
}
