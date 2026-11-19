package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	analyzerv1 "github.com/rampart-aspm/sonatype-analyzer/api/analyzer/v1"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// reporter is what the service needs from Sonatype: a test gives it a fake.
type reporter interface {
	report(ctx context.Context, coordinates []string) (map[string]componentReport, int, error)
}

// server implements the Rampart analyzer contract (pkg/api/analyzer/v1) on top of Sonatype OSS Index.
type server struct {
	analyzerv1.UnimplementedAnalyzerServiceServer
	idx        reporter
	cache      *reportCache
	ecosystems []string
	types      map[string]bool // the package types asked about; empty asks about every type
	health     healthState
}

func newServer(idx reporter, c config) *server {
	types := map[string]bool{}
	for _, t := range c.PURLTypes {
		types[t] = true
	}
	return &server{idx: idx, cache: newReportCache(c.CacheTTL, time.Now), ecosystems: c.Ecosystems, types: types}
}

func (s *server) GetMetadata(context.Context, *analyzerv1.GetMetadataRequest) (*analyzerv1.GetMetadataResponse, error) {
	return &analyzerv1.GetMetadataResponse{Name: "Sonatype OSS Index", Version: version, SupportedEcosystems: s.ecosystems}, nil
}

func (s *server) HealthCheck(context.Context, *analyzerv1.HealthCheckRequest) (*analyzerv1.HealthCheckResponse, error) {
	status, msg := s.health.snapshot()
	return &analyzerv1.HealthCheckResponse{Status: status, Message: msg}, nil
}

// Analyze looks up every component that has a versioned package URL of a type that is asked about. A component without one cannot be asked
// about and is counted as skipped, one of another type as unsupported: neither is guessed at, and both are in the metrics, so a caller can
// tell "nothing found" from "not looked at". The package URL goes to Sonatype without its qualifiers and subpath (see minimize). Each finding
// names the component (by its ref) it is for, one per component that shares the package.
func (s *server) Analyze(ctx context.Context, req *analyzerv1.AnalyzeRequest) (*analyzerv1.AnalyzeResponse, error) {
	refsByKey := map[string][]string{} // canon of the package URL -> the refs of the components that have it
	purlByKey := map[string]string{}   // canon -> the minimised package URL that is sent
	var order []string                 // keys in first-seen order, so the answer does not depend on map order
	skipped, unsupported := 0, 0
	for _, c := range req.GetComponents() {
		purl := strings.TrimSpace(c.GetPurl())
		switch {
		case purl == "" || !hasVersion(purl):
			skipped++
			continue
		case len(s.types) > 0 && !s.types[purlType(purl)]:
			unsupported++
			continue
		}
		key := canon(purl)
		if _, seen := purlByKey[key]; !seen {
			purlByKey[key] = minimize(purl)
			order = append(order, key)
		}
		refsByKey[key] = append(refsByKey[key], c.GetRef())
	}

	reports := map[string]componentReport{}
	var ask []string
	fromCache := 0
	for _, key := range order {
		if r, ok := s.cache.get(key); ok {
			reports[key] = r
			fromCache++
		} else {
			ask = append(ask, purlByKey[key])
		}
	}
	requests, unanswered := 0, 0
	if len(ask) > 0 {
		got, n, err := s.idx.report(ctx, ask)
		requests = n
		s.health.record(err)
		if err != nil {
			return nil, toStatus(err)
		}
		for _, purl := range ask {
			key := canon(purl)
			r, ok := got[key]
			if !ok {
				unanswered++ // Sonatype said nothing about it: not "clean", and not worth remembering
				continue
			}
			reports[key] = r
			s.cache.put(key, r)
		}
	}

	var findings []*analyzerv1.Finding
	seen := map[string]bool{}
	for _, key := range order {
		for _, v := range reports[key].Vulnerabilities {
			for _, ref := range refsByKey[key] {
				id := findingID(v)
				if id == "" || seen[ref+"\x00"+id] {
					continue
				}
				seen[ref+"\x00"+id] = true
				findings = append(findings, toFinding(ref, v))
			}
		}
	}
	return &analyzerv1.AnalyzeResponse{
		ScanId:   req.GetScanId(),
		Findings: findings,
		ExecutionMetrics: map[string]string{
			"components_received":    strconv.Itoa(len(req.GetComponents())),
			"components_skipped":     strconv.Itoa(skipped),
			"components_unsupported": strconv.Itoa(unsupported),
			"packages_queried":       strconv.Itoa(len(order)),
			"packages_from_cache":    strconv.Itoa(fromCache),
			"packages_unanswered":    strconv.Itoa(unanswered),
			"sonatype_requests":      strconv.Itoa(requests),
			"vulnerabilities_found":  strconv.Itoa(len(findings)),
		},
	}, nil
}

// findingID is the identifier of a vulnerability: its CVE when Sonatype gives one, else Sonatype's own.
func findingID(v vulnerability) string {
	if c := strings.TrimSpace(v.Cve); c != "" {
		return c
	}
	return strings.TrimSpace(v.ID)
}

var digits = regexp.MustCompile(`\d+`)

func toFinding(ref string, v vulnerability) *analyzerv1.Finding {
	title := strings.TrimSpace(v.Title)
	if title == "" {
		title = strings.TrimSpace(v.DisplayName)
	}
	desc := strings.TrimSpace(v.Description)
	if id := strings.TrimSpace(v.ID); id != "" && id != findingID(v) {
		desc = strings.TrimSpace(desc + " (Sonatype OSS Index id: " + id + ")")
	}
	var cwes []int32
	for _, d := range digits.FindAllString(v.Cwe, -1) {
		if n, err := strconv.ParseInt(d, 10, 32); err == nil && n > 0 {
			cwes = append(cwes, int32(n))
		}
	}
	return &analyzerv1.Finding{
		VulnerabilityId:      findingID(v),
		Title:                title,
		Severity:             severityOf(v.CvssScore, v.CvssVector),
		CvssScore:            v.CvssScore,
		CvssVector:           v.CvssVector,
		Cwes:                 cwes,
		AffectedComponentRef: ref,
		Description:          desc,
		SourceAdvisoryUrl:    strings.TrimSpace(v.Reference),
	}
}

// severityOf names a CVSS base score. A CVSS 3 or 4 vector starts "CVSS:"; a CVSS 2 vector does not, and its scale has no Critical.
// Without a score the severity is UNKNOWN: it is not guessed.
func severityOf(score float64, vector string) string {
	if score <= 0 {
		return "UNKNOWN"
	}
	v2 := vector != "" && !strings.HasPrefix(vector, "CVSS:")
	switch {
	case !v2 && score >= 9:
		return "CRITICAL"
	case score >= 7:
		return "HIGH"
	case score >= 4:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// toStatus turns a failure into the gRPC code Rampart can act on.
func toStatus(err error) error {
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		switch {
		case ae.Status == http.StatusUnauthorized:
			return status.Error(codes.Unauthenticated, "sonatype rejected the token (401): check the token and, with basic authentication, the user name")
		case ae.Status == http.StatusForbidden:
			return status.Error(codes.PermissionDenied, "sonatype refused the request (403): "+ae.Body)
		case ae.Status == http.StatusTooManyRequests:
			msg := "sonatype rate limit reached (429)"
			if ae.RetryAfter > 0 {
				msg += fmt.Sprintf(", retry after %s", ae.RetryAfter)
			}
			return status.Error(codes.ResourceExhausted, msg)
		case ae.Status >= 500:
			return status.Error(codes.Unavailable, ae.Error())
		default:
			return status.Error(codes.Internal, ae.Error())
		}
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	default:
		return status.Error(codes.Unavailable, "sonatype oss index could not be reached: "+err.Error())
	}
}

// healthState remembers how the last call to Sonatype went: a rejected token is the one failure the analyzer can say it will not recover from.
type healthState struct {
	mu         sync.Mutex
	authFailed bool
	last       string
}

func (h *healthState) record(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	var ae *apiError
	switch {
	case err == nil:
		h.authFailed, h.last = false, "last call to Sonatype succeeded at "+now
	case errors.As(err, &ae) && (ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden):
		h.authFailed, h.last = true, fmt.Sprintf("Sonatype rejected the token at %s (%d)", now, ae.Status)
	default:
		h.last = fmt.Sprintf("last call to Sonatype failed at %s: %v", now, err)
	}
}

func (h *healthState) snapshot() (analyzerv1.HealthCheckResponse_ServingStatus, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.authFailed {
		return analyzerv1.HealthCheckResponse_NOT_SERVING, h.last
	}
	if h.last == "" {
		return analyzerv1.HealthCheckResponse_SERVING, "ready; no call to Sonatype has been made yet"
	}
	return analyzerv1.HealthCheckResponse_SERVING, "ready; " + h.last
}

// reportCache keeps what Sonatype said about a package for a while. OSS Index limits how often it is asked, and the same packages come in
// SBOM after SBOM, so most lookups of a second upload cost nothing.
type reportCache struct {
	ttl  time.Duration
	now  func() time.Time
	mu   sync.Mutex
	data map[string]cachedReport
}

type cachedReport struct {
	report  componentReport
	expires time.Time
}

func newReportCache(ttl time.Duration, now func() time.Time) *reportCache {
	return &reportCache{ttl: ttl, now: now, data: map[string]cachedReport{}}
}

func (c *reportCache) get(key string) (componentReport, bool) {
	if c.ttl <= 0 {
		return componentReport{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.data[key]
	if !ok || !c.now().Before(e.expires) {
		delete(c.data, key)
		return componentReport{}, false
	}
	return e.report, true
}

func (c *reportCache) put(key string, r componentReport) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data[key] = cachedReport{report: r, expires: c.now().Add(c.ttl)}
	if len(c.data) > 50000 { // a bound, not a policy: drop the expired, then everything if still over
		for k, e := range c.data {
			if !c.now().Before(e.expires) {
				delete(c.data, k)
			}
		}
		if len(c.data) > 50000 {
			keys := make([]string, 0, len(c.data))
			for k := range c.data {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys[:len(keys)/2] {
				delete(c.data, k)
			}
		}
	}
}
