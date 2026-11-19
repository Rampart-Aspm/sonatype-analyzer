package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	analyzerv1 "github.com/rampart-aspm/sonatype-analyzer/api/analyzer/v1"
)

// fakeIndex answers from a table and counts how often it is asked.
type fakeIndex struct {
	reports map[string]componentReport // by lower-cased coordinate
	err     error
	calls   atomic.Int32
	asked   [][]string
}

func (f *fakeIndex) report(_ context.Context, coordinates []string) (map[string]componentReport, int, error) {
	f.calls.Add(1)
	f.asked = append(f.asked, coordinates)
	if f.err != nil {
		return nil, 1, f.err
	}
	out := map[string]componentReport{}
	for _, c := range coordinates {
		if r, ok := f.reports[strings.ToLower(c)]; ok {
			out[strings.ToLower(c)] = r
		}
	}
	return out, 1, nil
}

func comp(ref, purl string) *analyzerv1.Component { return &analyzerv1.Component{Ref: ref, Purl: purl} }

var lodash = componentReport{Coordinates: "pkg:npm/lodash@4.17.20", Vulnerabilities: []vulnerability{
	{ID: "sonatype-2021-0598", Title: "Command Injection", Description: "lodash template", CvssScore: 7.2, CvssVector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", Cve: "CVE-2021-23337", Cwe: "CWE-77", Reference: "https://ossindex.sonatype.org/vulnerability/x"},
	{ID: "sonatype-2020-0001", DisplayName: "Prototype Pollution", CvssScore: 9.8, CvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Cwe: "CWE-1321, CWE-20"},
}}

func newTestServer(f *fakeIndex) *server {
	return newServer(f, config{CacheTTL: time.Hour, Ecosystems: []string{"npm"}})
}

func TestAnalyzeMapsAVulnerabilityToAFindingOfTheComponent(t *testing.T) {
	f := &fakeIndex{reports: map[string]componentReport{"pkg:npm/lodash@4.17.20": lodash}}
	resp, err := newTestServer(f).Analyze(context.Background(), &analyzerv1.AnalyzeRequest{ScanId: "scan-1", Components: []*analyzerv1.Component{comp("c1", "pkg:npm/lodash@4.17.20")}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.ScanId != "scan-1" || len(resp.Findings) != 2 {
		t.Fatalf("want 2 findings for scan-1: %+v", resp)
	}
	a, b := resp.Findings[0], resp.Findings[1]
	// the CVE is the identifier when Sonatype gives one, and Sonatype's own id is kept in the description
	if a.VulnerabilityId != "CVE-2021-23337" || a.Title != "Command Injection" || a.Severity != "HIGH" || a.CvssScore != 7.2 || a.AffectedComponentRef != "c1" ||
		a.SourceAdvisoryUrl != "https://ossindex.sonatype.org/vulnerability/x" || !strings.Contains(a.Description, "sonatype-2021-0598") ||
		len(a.Cwes) != 1 || a.Cwes[0] != 77 {
		t.Errorf("first finding: %+v", a)
	}
	// without a CVE the id is Sonatype's; the title falls back to the display name; every CWE named is kept
	if b.VulnerabilityId != "sonatype-2020-0001" || b.Title != "Prototype Pollution" || b.Severity != "CRITICAL" || len(b.Cwes) != 2 || b.Cwes[0] != 1321 || b.Cwes[1] != 20 {
		t.Errorf("second finding: %+v", b)
	}
	m := resp.ExecutionMetrics
	if m["components_received"] != "1" || m["packages_queried"] != "1" || m["sonatype_requests"] != "1" || m["vulnerabilities_found"] != "2" {
		t.Errorf("metrics: %v", m)
	}
}

func TestAnalyzeAsksOncePerPackageAndAnswersEveryComponentThatHasIt(t *testing.T) {
	f := &fakeIndex{reports: map[string]componentReport{"pkg:npm/lodash@4.17.20": lodash}}
	resp, err := newTestServer(f).Analyze(context.Background(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{
		comp("a", "pkg:npm/lodash@4.17.20"), comp("b", "pkg:npm/Lodash@4.17.20"), comp("a", "pkg:npm/lodash@4.17.20"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 1 || len(f.asked[0]) != 1 {
		t.Fatalf("one package is asked about once, however many components (and cases) it has: %v", f.asked)
	}
	byRef := map[string]int{}
	for _, fd := range resp.Findings {
		byRef[fd.AffectedComponentRef]++
	}
	if byRef["a"] != 2 || byRef["b"] != 2 || len(resp.Findings) != 4 {
		t.Fatalf("2 findings for each of the 2 refs, and no duplicate for a ref listed twice: %v", byRef)
	}
}

func TestAnalyzeSkipsWhatItCannotAskAbout(t *testing.T) {
	f := &fakeIndex{}
	resp, err := newTestServer(f).Analyze(context.Background(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{
		comp("1", ""), comp("2", "pkg:npm/lodash"), comp("3", "  "),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 0 || resp.ExecutionMetrics["components_skipped"] != "3" || len(resp.Findings) != 0 {
		t.Fatalf("no purl, or no version, is skipped and counted, never sent: calls=%d %v", f.calls.Load(), resp.ExecutionMetrics)
	}
}

func TestAnalyzeRemembersAnswersAndNotTheAbsenceOfOne(t *testing.T) {
	f := &fakeIndex{reports: map[string]componentReport{"pkg:npm/lodash@4.17.20": lodash}}
	s := newTestServer(f)
	req := &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{comp("a", "pkg:npm/lodash@4.17.20"), comp("b", "pkg:npm/unknown@1.0.0")}}
	first, err := s.Analyze(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := s.Analyze(context.Background(), req)
	if first.ExecutionMetrics["packages_unanswered"] != "1" || second.ExecutionMetrics["packages_from_cache"] != "1" {
		t.Fatalf("first %v second %v", first.ExecutionMetrics, second.ExecutionMetrics)
	}
	// the package Sonatype said nothing about is asked again; the one it answered is not
	if len(f.asked) != 2 || len(f.asked[1]) != 1 || f.asked[1][0] != "pkg:npm/unknown@1.0.0" {
		t.Fatalf("second call must ask only about the package with no answer: %v", f.asked)
	}
	if len(first.Findings) != 2 || len(second.Findings) != 2 {
		t.Fatalf("a cached answer gives the same findings: %d vs %d", len(first.Findings), len(second.Findings))
	}
}

func TestAnalyzeWithTheCacheOffAsksEveryTime(t *testing.T) {
	f := &fakeIndex{reports: map[string]componentReport{"pkg:npm/lodash@4.17.20": lodash}}
	s := newServer(f, config{CacheTTL: 0})
	req := &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{comp("a", "pkg:npm/lodash@4.17.20")}}
	_, _ = s.Analyze(context.Background(), req)
	_, _ = s.Analyze(context.Background(), req)
	if f.calls.Load() != 2 {
		t.Fatalf("calls: %d", f.calls.Load())
	}
}

func TestCacheEntriesExpire(t *testing.T) {
	now := time.Now()
	c := newReportCache(time.Minute, func() time.Time { return now })
	c.put("k", componentReport{Coordinates: "k"})
	if _, ok := c.get("k"); !ok {
		t.Fatal("a fresh entry is found")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := c.get("k"); ok {
		t.Fatal("an expired entry is not")
	}
}

func TestSeverityFollowsTheScaleOfTheVector(t *testing.T) {
	for _, c := range []struct {
		score  float64
		vector string
		want   string
	}{
		{0, "", "UNKNOWN"}, {0.1, "CVSS:3.1/x", "LOW"}, {3.9, "CVSS:3.1/x", "LOW"}, {4.0, "CVSS:3.1/x", "MEDIUM"}, {6.9, "CVSS:3.1/x", "MEDIUM"},
		{7.0, "CVSS:3.1/x", "HIGH"}, {8.9, "CVSS:3.1/x", "HIGH"}, {9.0, "CVSS:3.1/x", "CRITICAL"}, {10, "CVSS:4.0/x", "CRITICAL"},
		{9.3, "AV:N/AC:M/Au:N/C:C/I:C/A:C", "HIGH"}, // CVSS 2 has no Critical
		{9.0, "", "CRITICAL"},                       // no vector: the score is read on the CVSS 3 scale
	} {
		if got := severityOf(c.score, c.vector); got != c.want {
			t.Errorf("severityOf(%v, %q) = %s, want %s", c.score, c.vector, got, c.want)
		}
	}
}

func TestFailuresBecomeTheCodeRampartCanActOn(t *testing.T) {
	for _, c := range []struct {
		err  error
		want codes.Code
	}{
		{&apiError{Status: 401}, codes.Unauthenticated},
		{&apiError{Status: 403, Body: "no"}, codes.PermissionDenied},
		{&apiError{Status: 429, RetryAfter: 9 * time.Second}, codes.ResourceExhausted},
		{&apiError{Status: 503}, codes.Unavailable},
		{&apiError{Status: 400}, codes.Internal},
		{context.DeadlineExceeded, codes.DeadlineExceeded},
		{context.Canceled, codes.Canceled},
		{errors.New("dial tcp: no route"), codes.Unavailable},
	} {
		s := newTestServer(&fakeIndex{err: c.err})
		_, err := s.Analyze(context.Background(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{comp("a", "pkg:npm/x@1.0.0")}})
		if status.Code(err) != c.want {
			t.Errorf("%v -> %v, want %v", c.err, status.Code(err), c.want)
		}
	}
	if st := toStatus(&apiError{Status: http.StatusTooManyRequests, RetryAfter: 9 * time.Second}); !strings.Contains(st.Error(), "9s") {
		t.Errorf("a rate limit says how long to wait: %v", st)
	}
}

func TestHealthSaysWhenTheTokenWasRejectedAndRecovers(t *testing.T) {
	f := &fakeIndex{err: &apiError{Status: 401}}
	s := newTestServer(f)
	h, _ := s.HealthCheck(context.Background(), &analyzerv1.HealthCheckRequest{})
	if h.Status != analyzerv1.HealthCheckResponse_SERVING || !strings.Contains(h.Message, "no call") {
		t.Fatalf("before any call: %+v", h)
	}
	req := &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{comp("a", "pkg:npm/x@1.0.0")}}
	_, _ = s.Analyze(context.Background(), req)
	h, _ = s.HealthCheck(context.Background(), &analyzerv1.HealthCheckRequest{})
	if h.Status != analyzerv1.HealthCheckResponse_NOT_SERVING || !strings.Contains(h.Message, "rejected the token") {
		t.Fatalf("after a 401: %+v", h)
	}
	// a failure that proves nothing about the token does not clear the rejection: only a success does
	f.err = &apiError{Status: 503}
	_, _ = s.Analyze(context.Background(), req)
	h, _ = s.HealthCheck(context.Background(), &analyzerv1.HealthCheckRequest{})
	if h.Status != analyzerv1.HealthCheckResponse_NOT_SERVING || !strings.Contains(h.Message, "failed") {
		t.Fatalf("after a 503 that follows a 401: %+v", h)
	}
	f.err = nil
	_, _ = s.Analyze(context.Background(), req)
	h, _ = s.HealthCheck(context.Background(), &analyzerv1.HealthCheckRequest{})
	if h.Status != analyzerv1.HealthCheckResponse_SERVING || !strings.Contains(h.Message, "succeeded") {
		t.Fatalf("after a success: %+v", h)
	}
}

func TestMetadataStatesWhatItWasToldAndNothingMore(t *testing.T) {
	m, _ := newTestServer(&fakeIndex{}).GetMetadata(context.Background(), &analyzerv1.GetMetadataRequest{})
	if m.Name != "Sonatype OSS Index" || m.Version == "" || len(m.SupportedEcosystems) != 1 || m.SupportedEcosystems[0] != "npm" {
		t.Fatalf("%+v", m)
	}
	m, _ = newServer(&fakeIndex{}, config{}).GetMetadata(context.Background(), &analyzerv1.GetMetadataRequest{})
	if len(m.SupportedEcosystems) != 0 {
		t.Fatalf("with none configured it must not invent a list: %v", m.SupportedEcosystems)
	}
}

// A failure that may pass (Sonatype busy, the network) is not a reason to say "not serving" when the token was never rejected.
func TestHealthStaysServingThroughAFailureThatMayPass(t *testing.T) {
	s := newTestServer(&fakeIndex{err: &apiError{Status: 503}})
	_, _ = s.Analyze(context.Background(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{comp("a", "pkg:npm/x@1.0.0")}})
	h, _ := s.HealthCheck(context.Background(), &analyzerv1.HealthCheckRequest{})
	if h.Status != analyzerv1.HealthCheckResponse_SERVING || !strings.Contains(h.Message, "failed") {
		t.Fatalf("%+v", h)
	}
}

// A component whose package URL has a qualifier is asked about without it: with it Sonatype answers "no vulnerabilities" (checked against the real
// service), which would be a false all-clear.
func TestAnalyzeSendsThePackageWithoutItsQualifiersAndStillFindsTheAnswer(t *testing.T) {
	log4j := componentReport{Coordinates: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Vulnerabilities: []vulnerability{{ID: "CVE-2021-44228", Cve: "CVE-2021-44228", CvssScore: 10, CvssVector: "CVSS:3.1/AV:N"}}}
	f := &fakeIndex{reports: map[string]componentReport{canon(log4j.Coordinates): log4j}}
	resp, err := newTestServer(f).Analyze(context.Background(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{
		comp("a", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"), comp("b", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1#sub"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 1 || len(f.asked[0]) != 1 || f.asked[0][0] != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
		t.Fatalf("one coordinate, without qualifier or subpath: %v", f.asked)
	}
	if len(resp.Findings) != 2 || resp.Findings[0].Severity != "CRITICAL" {
		t.Fatalf("both components get the finding: %+v", resp.Findings)
	}
}

// Sonatype answers gin@1.6.0 as gin@v1.6.0 and @angular/core as %40angular/core: the answer is still matched to the component.
func TestAnalyzeMatchesAnAnswerThatSonatypeRewrote(t *testing.T) {
	f := &fakeIndex{reports: map[string]componentReport{
		canon("pkg:golang/github.com/gin-gonic/gin@v1.6.0"): {Coordinates: "pkg:golang/github.com/gin-gonic/gin@v1.6.0", Vulnerabilities: []vulnerability{{ID: "CVE-1", Cve: "CVE-1"}}},
		canon("pkg:npm/%40angular/core@12.0.0"):             {Coordinates: "pkg:npm/%40angular/core@12.0.0", Vulnerabilities: []vulnerability{{ID: "CVE-2", Cve: "CVE-2"}}},
	}}
	resp, err := newTestServer(f).Analyze(context.Background(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{
		comp("gin", "pkg:golang/github.com/gin-gonic/gin@1.6.0"), comp("ng", "pkg:npm/@angular/core@12.0.0"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Findings) != 2 || resp.ExecutionMetrics["packages_unanswered"] != "0" {
		t.Fatalf("both answers must be found: %+v %v", resp.Findings, resp.ExecutionMetrics)
	}
}

func TestAnalyzeDoesNotAskAboutATypeItIsNotToldToAskAbout(t *testing.T) {
	f := &fakeIndex{}
	s := newServer(f, config{CacheTTL: time.Hour, PURLTypes: []string{"npm", "maven"}})
	resp, err := s.Analyze(context.Background(), &analyzerv1.AnalyzeRequest{Components: []*analyzerv1.Component{
		comp("a", "pkg:deb/debian/openssl@1.1.1"), comp("b", "pkg:npm/x@1.0.0"), comp("c", "pkg:oci/alpine@3.18"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.asked) != 1 || len(f.asked[0]) != 1 || resp.ExecutionMetrics["components_unsupported"] != "2" || resp.ExecutionMetrics["packages_queried"] != "1" {
		t.Fatalf("only the npm package is asked about, and the two others are counted: %v %v", f.asked, resp.ExecutionMetrics)
	}
}
