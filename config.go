package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// maxBatch is the most coordinates one Sonatype OSS Index request may carry.
const maxBatch = 128

// config is everything the analyzer is told from outside. The token is never read from the environment or an argument: only from a
// file, which a Kubernetes Secret volume provides, so it cannot show up in a process listing or a manifest.
type config struct {
	Listen      string        // ANALYZER_LISTEN, the gRPC address
	BaseURL     string        // OSSINDEX_BASE_URL
	ReportPath  string        // OSSINDEX_REPORT_PATH
	Auth        string        // OSSINDEX_AUTH: auto (the default: a sonatype_pat_ token is bearer, any other is basic), bearer, or basic (user name and token)
	PURLTypes   []string      // ANALYZER_PURL_TYPES: the package types that are asked about; the others are skipped
	Username    string        // OSSINDEX_USERNAME, for basic: the account's user name (its e-mail address)
	Token       string        // read from OSSINDEX_TOKEN_FILE
	CacheTTL    time.Duration // OSSINDEX_CACHE_TTL, 0 turns the cache off
	BatchSize   int           // OSSINDEX_BATCH_SIZE, at most 128
	HTTPTimeout time.Duration // OSSINDEX_HTTP_TIMEOUT, for one request to Sonatype
	Retries     int           // OSSINDEX_RETRIES, for a 429 or a 5xx
	Ecosystems  []string      // what GetMetadata reports as supported: the package types asked about
	TLSCertFile string        // TLS_CERT_FILE and TLS_KEY_FILE serve gRPC over TLS
	TLSKeyFile  string
}

// loadConfig reads the configuration from getenv and readFile (both injected, so a test needs neither a process nor a disk).
func loadConfig(getenv func(string) string, readFile func(string) ([]byte, error)) (config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if readFile == nil {
		readFile = os.ReadFile
	}
	def := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}
	c := config{
		Listen: def("ANALYZER_LISTEN", ":50051"),
		// Sonatype Guide is where OSS Index continues (its compatibility API answers the same /api/v3/component-report); the original
		// https://ossindex.sonatype.org is still answering and is for accounts that have not moved (OSSINDEX_AUTH=basic).
		BaseURL:     strings.TrimRight(def("OSSINDEX_BASE_URL", "https://api.guide.sonatype.com"), "/"),
		ReportPath:  def("OSSINDEX_REPORT_PATH", "/api/v3/component-report"),
		Auth:        strings.ToLower(def("OSSINDEX_AUTH", "auto")),
		Username:    def("OSSINDEX_USERNAME", ""),
		TLSCertFile: def("TLS_CERT_FILE", ""),
		TLSKeyFile:  def("TLS_KEY_FILE", ""),
	}
	var errs []error
	dur := func(key, fallback string) time.Duration {
		d, err := time.ParseDuration(def(key, fallback))
		if err != nil || d < 0 {
			errs = append(errs, fmt.Errorf("%s: %q is not a duration such as 30s or 6h", key, getenv(key)))
		}
		return d
	}
	integer := func(key string, fallback int) int {
		n, err := strconv.Atoi(def(key, strconv.Itoa(fallback)))
		if err != nil || n < 0 {
			errs = append(errs, fmt.Errorf("%s: %q is not a whole number", key, getenv(key)))
		}
		return n
	}
	c.CacheTTL = dur("OSSINDEX_CACHE_TTL", "6h")
	c.HTTPTimeout = dur("OSSINDEX_HTTP_TIMEOUT", "30s")
	c.BatchSize = integer("OSSINDEX_BATCH_SIZE", maxBatch)
	c.Retries = integer("OSSINDEX_RETRIES", 2)
	c.PURLTypes = defaultPURLTypes
	if v := def("ANALYZER_PURL_TYPES", ""); v != "" {
		c.PURLTypes = nil
		for _, t := range strings.Split(v, ",") {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				c.PURLTypes = append(c.PURLTypes, t)
			}
		}
	}
	c.Ecosystems = c.PURLTypes

	if c.BatchSize < 1 || c.BatchSize > maxBatch {
		errs = append(errs, fmt.Errorf("OSSINDEX_BATCH_SIZE: %d is outside 1 to %d, the most one request may carry", c.BatchSize, maxBatch))
	}
	u, err := url.Parse(c.BaseURL)
	switch {
	case err != nil || u.Host == "":
		errs = append(errs, fmt.Errorf("OSSINDEX_BASE_URL: %q is not an address", c.BaseURL))
	case u.Scheme != "https":
		// The token goes in every request: it is never sent in the clear.
		errs = append(errs, fmt.Errorf("OSSINDEX_BASE_URL: %q must be https, because the token is sent with every request", c.BaseURL))
	}
	if !strings.HasPrefix(c.ReportPath, "/") {
		errs = append(errs, fmt.Errorf("OSSINDEX_REPORT_PATH: %q must start with /", c.ReportPath))
	}
	switch c.Auth {
	case "auto", "bearer", "basic":
	default:
		errs = append(errs, fmt.Errorf("OSSINDEX_AUTH: %q is none of auto, bearer, basic", c.Auth))
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, errors.New("TLS_CERT_FILE and TLS_KEY_FILE go together"))
	}

	path := strings.TrimSpace(getenv("OSSINDEX_TOKEN_FILE"))
	if path == "" {
		errs = append(errs, errors.New("OSSINDEX_TOKEN_FILE is required: the path of a file holding the API token (a mounted Secret)"))
	} else if b, err := readFile(path); err != nil {
		errs = append(errs, fmt.Errorf("OSSINDEX_TOKEN_FILE: %w", err))
	} else if c.Token = strings.TrimSpace(string(b)); c.Token == "" {
		errs = append(errs, fmt.Errorf("OSSINDEX_TOKEN_FILE: %s is empty", path))
	}
	// the user name is needed when the token will be sent with basic authentication
	if c.Token != "" && !useBearer(c) && c.Username == "" {
		errs = append(errs, errors.New("OSSINDEX_USERNAME is required when the token is sent with basic authentication (OSSINDEX_AUTH=basic, or auto with a token that is not a sonatype_pat_ one): the account's user name; the token is the password"))
	}
	return c, errors.Join(errs...)
}
