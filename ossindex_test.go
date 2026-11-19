package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sonatype is a stand-in for OSS Index: it records each request and answers with handler.
type sonatype struct {
	*httptest.Server
	requests atomic.Int32
	batches  [][]string
	auth     []string
}

func newSonatype(t *testing.T, handler func(n int, coords []string, w http.ResponseWriter)) *sonatype {
	t.Helper()
	s := &sonatype{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(s.requests.Add(1))
		if r.Method != http.MethodPost || r.URL.Path != "/api/v3/component-report" {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			http.Error(w, "content type "+ct, http.StatusUnsupportedMediaType)
			return
		}
		var body struct {
			Coordinates []string `json:"coordinates"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.batches = append(s.batches, body.Coordinates)
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		handler(n, body.Coordinates, w)
	}))
	t.Cleanup(s.Close)
	return s
}

func okEmpty(_ int, coords []string, w http.ResponseWriter) {
	reports := make([]componentReport, 0, len(coords))
	for _, c := range coords {
		reports = append(reports, componentReport{Coordinates: c})
	}
	_ = json.NewEncoder(w).Encode(reports)
}

func testIndex(url string, auth string) *ossIndex {
	o := newOSSIndex(config{BaseURL: url, ReportPath: "/api/v3/component-report", Auth: auth, Username: "ada@example.com", Token: "t0ken", BatchSize: 128, Retries: 2, HTTPTimeout: 5 * time.Second})
	o.sleep = func(context.Context, time.Duration) error { return nil } // no real waiting
	return o
}

func coords(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("pkg:npm/pkg%d@1.0.%d", i, i)
	}
	return out
}

func TestReportSendsAtMostOneBatchPerRequestAndKeepsEveryAnswer(t *testing.T) {
	s := newSonatype(t, okEmpty)
	got, requests, err := testIndex(s.URL, "basic").report(context.Background(), coords(300))
	if err != nil {
		t.Fatal(err)
	}
	if requests != 3 || len(s.batches) != 3 || len(s.batches[0]) != 128 || len(s.batches[1]) != 128 || len(s.batches[2]) != 44 {
		t.Fatalf("300 coordinates must go as 128, 128 and 44: %d requests, batches %d/%d/%d", requests, len(s.batches[0]), len(s.batches[1]), len(s.batches[2]))
	}
	if len(got) != 300 {
		t.Fatalf("every coordinate has an answer, got %d", len(got))
	}
}

func TestReportAuthenticatesWithBasicOrBearer(t *testing.T) {
	s := newSonatype(t, okEmpty)
	if _, _, err := testIndex(s.URL, "basic").report(context.Background(), coords(1)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := testIndex(s.URL, "bearer").report(context.Background(), coords(1)); err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.SetBasicAuth("ada@example.com", "t0ken")
	if s.auth[0] != r.Header.Get("Authorization") {
		t.Errorf("basic: got %q want %q", s.auth[0], r.Header.Get("Authorization"))
	}
	if s.auth[1] != "Bearer t0ken" {
		t.Errorf("bearer: got %q", s.auth[1])
	}
}

func TestReportMatchesAnswersWhateverTheCaseOfTheCoordinate(t *testing.T) {
	s := newSonatype(t, func(_ int, _ []string, w http.ResponseWriter) {
		_ = json.NewEncoder(w).Encode([]componentReport{{Coordinates: "pkg:npm/Lodash@4.17.20", Vulnerabilities: []vulnerability{{ID: "x"}}}})
	})
	got, _, err := testIndex(s.URL, "basic").report(context.Background(), []string{"pkg:npm/lodash@4.17.20"})
	if err != nil || len(got["pkg:npm/lodash@4.17.20"].Vulnerabilities) != 1 {
		t.Fatalf("an answer that differs only in case must still be found: %v %+v", err, got)
	}
}

func TestReportRetriesARateLimitAndWaitsAsAsked(t *testing.T) {
	s := newSonatype(t, func(n int, coords []string, w http.ResponseWriter) {
		if n == 1 {
			w.Header().Set("Retry-After", "7")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		okEmpty(n, coords, w)
	})
	o := testIndex(s.URL, "basic")
	var waited []time.Duration
	o.sleep = func(_ context.Context, d time.Duration) error { waited = append(waited, d); return nil }
	_, requests, err := o.report(context.Background(), coords(1))
	if err != nil || requests != 2 {
		t.Fatalf("one 429 then success: %d requests, %v", requests, err)
	}
	if len(waited) != 1 || waited[0] != 7*time.Second {
		t.Errorf("it must wait the Retry-After it was given, waited %v", waited)
	}
}

func TestReportGivesUpAfterTheRetriesAndNeverRetriesARejectedToken(t *testing.T) {
	always := newSonatype(t, func(_ int, _ []string, w http.ResponseWriter) { http.Error(w, "busy", http.StatusServiceUnavailable) })
	_, requests, err := testIndex(always.URL, "basic").report(context.Background(), coords(1))
	var ae *apiError
	if !errors.As(err, &ae) || ae.Status != 503 || requests != 3 {
		t.Fatalf("a 503 is tried 1+2 times and then reported: %d requests, %v", requests, err)
	}
	denied := newSonatype(t, func(_ int, _ []string, w http.ResponseWriter) { http.Error(w, "no", http.StatusUnauthorized) })
	_, requests, err = testIndex(denied.URL, "basic").report(context.Background(), coords(1))
	if !errors.As(err, &ae) || ae.Status != 401 || requests != 1 {
		t.Fatalf("a 401 is not retried: %d requests, %v", requests, err)
	}
}

func TestReportStopsWhenTheCallerGivesUp(t *testing.T) {
	s := newSonatype(t, func(_ int, _ []string, w http.ResponseWriter) { http.Error(w, "busy", http.StatusTooManyRequests) })
	o := testIndex(s.URL, "basic")
	o.sleep = func(ctx context.Context, _ time.Duration) error { return context.Canceled }
	if _, _, err := o.report(context.Background(), coords(1)); !errors.Is(err, context.Canceled) {
		t.Fatalf("the wait ends with the caller: %v", err)
	}
}

func TestReportRefusesAnAnswerThatIsNotAListOfReports(t *testing.T) {
	s := newSonatype(t, func(_ int, _ []string, w http.ResponseWriter) { _, _ = w.Write([]byte(`{"oops":true}`)) })
	if _, _, err := testIndex(s.URL, "basic").report(context.Background(), coords(1)); err == nil || !strings.Contains(err.Error(), "not a list") {
		t.Fatalf("got %v", err)
	}
}

func TestTheTokenIsSentAsBearerOrBasicAsTheSchemeSays(t *testing.T) {
	s := newSonatype(t, okEmpty)
	for _, c := range []struct {
		name string
		cfg  config
		want string
	}{
		{"auto with a personal access token", config{Auth: "auto", Token: "sonatype_pat_abc"}, "Bearer sonatype_pat_abc"},
		{"auto with an older token", config{Auth: "auto", Token: "old", Username: "ada@example.com"}, "basic"},
		{"bearer forced", config{Auth: "bearer", Token: "old"}, "Bearer old"},
		{"basic forced", config{Auth: "basic", Token: "sonatype_pat_abc", Username: "ada@example.com"}, "basic"},
	} {
		cfg := c.cfg
		cfg.BaseURL, cfg.ReportPath, cfg.BatchSize, cfg.HTTPTimeout = s.URL, "/api/v3/component-report", 128, 5*time.Second
		s.auth = nil
		if _, _, err := newOSSIndex(cfg).report(context.Background(), coords(1)); err != nil {
			t.Fatal(err)
		}
		got := s.auth[0]
		if c.want == "basic" {
			if !strings.HasPrefix(got, "Basic ") {
				t.Errorf("%s: got %q, want a Basic header", c.name, got)
			}
		} else if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
