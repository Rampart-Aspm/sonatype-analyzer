package main

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
func files(m map[string]string) func(string) ([]byte, error) {
	return func(p string) ([]byte, error) {
		if v, ok := m[p]; ok {
			return []byte(v), nil
		}
		return nil, fs.ErrNotExist
	}
}

func TestLoadConfigDefaultsAndTokenFromFile(t *testing.T) {
	c, err := loadConfig(env(map[string]string{"OSSINDEX_TOKEN_FILE": "/secret/token"}), files(map[string]string{"/secret/token": "  sonatype_pat_abc\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Token != "sonatype_pat_abc" || c.BaseURL != "https://api.guide.sonatype.com" || c.ReportPath != "/api/v3/component-report" || c.Auth != "auto" ||
		c.BatchSize != 128 || c.CacheTTL != 6*time.Hour || c.Retries != 2 || c.Listen != ":50051" || !useBearer(c) {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if strings.Join(c.PURLTypes, ",") != strings.Join(defaultPURLTypes, ",") || strings.Join(c.Ecosystems, ",") != strings.Join(defaultPURLTypes, ",") {
		t.Fatalf("the default types are Dependency-Track's, and GetMetadata reports them: %v / %v", c.PURLTypes, c.Ecosystems)
	}
}

func TestLoadConfigAutoPicksTheSchemeFromTheToken(t *testing.T) {
	pat, err := loadConfig(env(map[string]string{"OSSINDEX_TOKEN_FILE": "/t"}), files(map[string]string{"/t": "sonatype_pat_x"}))
	if err != nil || !useBearer(pat) {
		t.Fatalf("a personal access token is a bearer token and needs no user name: %v", err)
	}
	if _, err := loadConfig(env(map[string]string{"OSSINDEX_TOKEN_FILE": "/t"}), files(map[string]string{"/t": "an-older-token"})); err == nil || !strings.Contains(err.Error(), "OSSINDEX_USERNAME is required") {
		t.Fatalf("any other token is sent with basic authentication and needs the user name: %v", err)
	}
	old, err := loadConfig(env(map[string]string{"OSSINDEX_TOKEN_FILE": "/t", "OSSINDEX_USERNAME": "ada@example.com"}), files(map[string]string{"/t": "an-older-token"}))
	if err != nil || useBearer(old) {
		t.Fatalf("with a user name it is basic: %v", err)
	}
	forced, err := loadConfig(env(map[string]string{"OSSINDEX_TOKEN_FILE": "/t", "OSSINDEX_AUTH": "bearer"}), files(map[string]string{"/t": "an-older-token"}))
	if err != nil || !useBearer(forced) {
		t.Fatalf("bearer is bearer whatever the token looks like: %v", err)
	}
}

func TestLoadConfigLegacyBasicAndAnExplicitListOfTypes(t *testing.T) {
	c, err := loadConfig(env(map[string]string{"OSSINDEX_AUTH": "Basic", "OSSINDEX_USERNAME": "ada@example.com", "OSSINDEX_TOKEN_FILE": "/t", "OSSINDEX_BASE_URL": "https://ossindex.sonatype.org/", "ANALYZER_PURL_TYPES": " NPM, maven ,,pypi"}), files(map[string]string{"/t": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth != "basic" || c.Username != "ada@example.com" || c.BaseURL != "https://ossindex.sonatype.org" || strings.Join(c.PURLTypes, ",") != "npm,maven,pypi" || useBearer(c) {
		t.Fatalf("unexpected: %+v", c)
	}
}

func TestLoadConfigRefusesEveryMistakeAndSaysAllOfThem(t *testing.T) {
	_, err := loadConfig(env(map[string]string{
		"OSSINDEX_BASE_URL": "http://ossindex.example.org", "OSSINDEX_AUTH": "digest", "OSSINDEX_BATCH_SIZE": "500", "OSSINDEX_CACHE_TTL": "soon",
		"OSSINDEX_REPORT_PATH": "api", "TLS_CERT_FILE": "/c", "OSSINDEX_RETRIES": "-1",
	}), files(nil))
	if err == nil {
		t.Fatal("a configuration full of mistakes must be refused")
	}
	for _, want := range []string{"must be https", "none of auto, bearer, basic", "outside 1 to 128", "not a duration", "must start with /", "go together", "not a whole number", "OSSINDEX_TOKEN_FILE is required"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error must say %q:\n%v", want, err)
		}
	}
}

func TestLoadConfigRefusesATokenThatIsMissingOrEmptyAndBasicWithoutAUserName(t *testing.T) {
	if _, err := loadConfig(env(map[string]string{"OSSINDEX_TOKEN_FILE": "/nope"}), files(nil)); err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a token file that does not exist: %v", err)
	}
	if _, err := loadConfig(env(map[string]string{"OSSINDEX_TOKEN_FILE": "/t"}), files(map[string]string{"/t": " \n"})); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("an empty token file: %v", err)
	}
	if _, err := loadConfig(env(map[string]string{"OSSINDEX_AUTH": "basic", "OSSINDEX_TOKEN_FILE": "/t"}), files(map[string]string{"/t": "x"})); err == nil || !strings.Contains(err.Error(), "OSSINDEX_USERNAME is required") {
		t.Errorf("basic without a user name: %v", err)
	}
}
