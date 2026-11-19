package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// maxResponseBytes bounds what is read from Sonatype for one request: 128 components with their vulnerabilities are far below it.
const maxResponseBytes = 32 << 20

// vulnerability and componentReport are the fields of Sonatype's component-report answer that this analyzer uses (the names are those
// of the ComponentReport and ComponentReportVulnerability models in Sonatype's own Go client, sonatype-nexus-community/ossindex-api-client-go).
type vulnerability struct {
	ID                 string   `json:"id"`
	DisplayName        string   `json:"displayName"`
	Title              string   `json:"title"`
	Description        string   `json:"description"`
	CvssScore          float64  `json:"cvssScore"`
	CvssVector         string   `json:"cvssVector"`
	Cve                string   `json:"cve"`
	Cwe                string   `json:"cwe"`
	Reference          string   `json:"reference"`
	ExternalReferences []string `json:"externalReferences"`
	VersionRanges      []string `json:"versionRanges"`
}

type componentReport struct {
	Coordinates     string          `json:"coordinates"`
	Description     string          `json:"description"`
	Reference       string          `json:"reference"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
}

// apiError is a refusal by Sonatype: the status, and how long it asked us to wait (Retry-After) when it did.
type apiError struct {
	Status     int
	RetryAfter time.Duration
	Body       string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("sonatype oss index answered %d %s: %s", e.Status, http.StatusText(e.Status), e.Body)
}

// patPrefix starts a Sonatype Guide personal access token, which is sent as a Bearer token.
const patPrefix = "sonatype_pat_"

// useBearer says whether the token is sent as a Bearer token: always with bearer, never with basic, and with auto (the default) when it is a
// personal access token (sonatype_pat_...), as Dependency-Track decides it.
func useBearer(c config) bool {
	switch c.Auth {
	case "bearer":
		return true
	case "basic":
		return false
	default:
		return strings.HasPrefix(c.Token, patPrefix)
	}
}

// ossIndex calls Sonatype OSS Index.
type ossIndex struct {
	baseURL, path string
	auth          func(*http.Request)
	http          *http.Client
	batch         int
	retries       int
	sleep         func(context.Context, time.Duration) error // replaced in tests
}

func newOSSIndex(c config) *ossIndex {
	return &ossIndex{
		baseURL: c.BaseURL, path: c.ReportPath, batch: c.BatchSize, retries: c.Retries,
		http: &http.Client{Timeout: c.HTTPTimeout},
		auth: func(r *http.Request) {
			if useBearer(c) {
				r.Header.Set("Authorization", "Bearer "+c.Token)
				return
			}
			r.SetBasicAuth(c.Username, c.Token)
		},
		sleep: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		},
	}
}

// report asks for the vulnerabilities of every coordinate, at most batch of them per request. It returns what was found, keyed by canon of
// the coordinate Sonatype names in the answer (it rewrites what it echoes), and how many requests it made.
func (o *ossIndex) report(ctx context.Context, coordinates []string) (map[string]componentReport, int, error) {
	out := make(map[string]componentReport, len(coordinates))
	requests := 0
	for start := 0; start < len(coordinates); start += o.batch {
		end := min(start+o.batch, len(coordinates))
		reports, n, err := o.post(ctx, coordinates[start:end])
		requests += n
		if err != nil {
			return nil, requests, err
		}
		for _, r := range reports {
			out[canon(r.Coordinates)] = r
		}
	}
	return out, requests, nil
}

// post sends one batch, trying again (up to retries) when Sonatype says to slow down (429) or fails (5xx).
func (o *ossIndex) post(ctx context.Context, batch []string) ([]componentReport, int, error) {
	body, err := json.Marshal(map[string][]string{"coordinates": batch})
	if err != nil {
		return nil, 0, err
	}
	requests := 0
	for attempt := 0; ; attempt++ {
		requests++
		reports, err := o.once(ctx, body)
		if err == nil {
			return reports, requests, nil
		}
		ae, isAPI := err.(*apiError)
		retryable := isAPI && (ae.Status == http.StatusTooManyRequests || ae.Status >= 500)
		if !retryable || attempt >= o.retries {
			return nil, requests, err
		}
		wait := ae.RetryAfter
		if wait <= 0 {
			wait = 500 * time.Millisecond << attempt
		}
		wait = min(wait, 30*time.Second)
		if err := o.sleep(ctx, wait); err != nil {
			return nil, requests, err
		}
	}
}

func (o *ossIndex) once(ctx context.Context, body []byte) ([]componentReport, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.baseURL+o.path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "rampart-sonatype-oss-index-analyzer")
	o.auth(req)
	resp, err := o.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		ae := &apiError{Status: resp.StatusCode, Body: strings.TrimSpace(string(data))}
		if len(ae.Body) > 300 {
			ae.Body = ae.Body[:300] + "..."
		}
		if secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && secs > 0 {
			ae.RetryAfter = time.Duration(secs) * time.Second
		}
		return nil, ae
	}
	var reports []componentReport
	if err := json.Unmarshal(data, &reports); err != nil {
		return nil, fmt.Errorf("sonatype oss index sent an answer that is not a list of component reports: %w", err)
	}
	return reports, nil
}
