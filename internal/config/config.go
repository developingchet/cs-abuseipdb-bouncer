package config

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

// Config holds all runtime configuration.
type Config struct {
	// CrowdSec LAPI connection
	LAPIURL         string `koanf:"crowdsec_lapi_url"`
	LAPIKey         string `koanf:"crowdsec_lapi_key"`
	LAPITLSCertPath string `koanf:"crowdsec_lapi_tls_cert_path"`
	LAPITLSKeyPath  string `koanf:"crowdsec_lapi_tls_key_path"`
	LAPITLSCAPath   string `koanf:"crowdsec_lapi_tls_ca_cert_path"`

	// AbuseIPDB
	AbuseIPDBAPIKey string        `koanf:"abuseipdb_api_key"`
	DailyLimit      int           `koanf:"abuseipdb_daily_limit"`
	Precheck        bool          `koanf:"abuseipdb_precheck"`
	MinDuration     time.Duration `koanf:"abuseipdb_min_duration"`

	// Raw comma-separated decision types from REPORT_DECISION_TYPES; empty
	// or "*" reports every type.
	ReportDecisionTypesRaw string `koanf:"report_decision_types"`
	// Parsed at startup from ReportDecisionTypesRaw: lowercase types, or nil
	// to report every type. Not loaded by koanf.
	ReportDecisionTypes []string

	// Operational
	LogLevel         string        `koanf:"log_level"`
	LogFormat        string        `koanf:"log_format"`
	PollInterval     time.Duration `koanf:"poll_interval"`
	LAPITimeout      time.Duration `koanf:"lapi_timeout"`
	CooldownDuration time.Duration `koanf:"cooldown_duration"`
	DataDir          string        `koanf:"data_dir"` // falls back to STATE_DIR for legacy compatibility
	MetricsEnabled   bool          `koanf:"metrics_enabled"`
	MetricsAddr      string        `koanf:"metrics_addr"` // "" = disabled
	TLSSkipVerify    bool          `koanf:"tls_skip_verify"`

	// Concurrency
	WorkerCount          int           `koanf:"worker_count"`
	WorkerBuffer         int           `koanf:"worker_buffer"`
	JanitorInterval      time.Duration `koanf:"janitor_interval"`
	RetryCheckInterval   time.Duration `koanf:"retry_check_interval"`
	UsageMetricsEnabled  bool          `koanf:"usage_metrics_enabled"`
	UsageMetricsInterval time.Duration `koanf:"usage_metrics_interval"`

	// Whitelist
	// Raw comma-separated CIDR/IP string from IP_WHITELIST env var.
	WhitelistCIDR string `koanf:"ip_whitelist"`
	// Parsed at startup from WhitelistCIDR. Not loaded by koanf.
	Whitelist []netip.Prefix

	// BuildVersion is injected by main at runtime and is not loaded from env/file.
	BuildVersion string
}

// Validation bounds for config fields.
const (
	maxDailyLimit           = 50000
	minPollInterval         = 2 * time.Second
	minLAPITimeout          = 200 * time.Millisecond
	minCooldownDuration     = time.Minute
	maxWorkerCount          = 64
	maxWorkerBuffer         = 10000
	minJanitorInterval      = 30 * time.Second
	minRetryCheckInterval   = 10 * time.Second
	minUsageMetricsInterval = 10 * time.Minute
)

// defaults is the lowest-priority layer.
var defaults = map[string]any{
	"crowdsec_lapi_url":      "",
	"crowdsec_lapi_key":      "",
	"abuseipdb_api_key":      "",
	"abuseipdb_daily_limit":  1000,
	"abuseipdb_precheck":     false,
	"log_level":              "info",
	"log_format":             "json",
	"poll_interval":          10 * time.Second,
	"lapi_timeout":           10 * time.Second,
	"cooldown_duration":      15 * time.Minute,
	"data_dir":               "/data",
	"metrics_enabled":        true,
	"metrics_addr":           "127.0.0.1:9090",
	"tls_skip_verify":        false,
	"worker_count":           4,
	"worker_buffer":          256,
	"janitor_interval":       5 * time.Minute,
	"retry_check_interval":   30 * time.Second,
	"usage_metrics_enabled":  true,
	"usage_metrics_interval": 30 * time.Minute,
}

var (
	loadDefaultsLayer = func(k *koanf.Koanf) error {
		return k.Load(confmap.Provider(defaults, "."), nil)
	}
	loadEnvLayer = func(k *koanf.Koanf) error {
		return k.Load(env.ProviderWithValue("", ".", func(key, value string) (string, interface{}) {
			k := envKeyMapper(key)
			if k == "" {
				return "", nil
			}
			return k, stripQuotes(value)
		}), nil)
	}
	statFile = os.Stat
	openFile = os.Open
)

func envKeyMapper(s string) string {
	if s == "ABUSEIPDB_MIN_DURATION" {
		return "" // skip; handled manually below
	}
	return strings.ToLower(s)
}

// stripQuotes removes a single layer of surrounding single or double quotes
// from s (after trimming whitespace). This lets env vars set as KEY='value'
// or KEY="value" (common in .env files and some shells) work transparently.
func stripQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// Load reads configuration from (lowest → highest priority):
//  1. Built-in defaults
//  2. YAML file at CONFIG_FILE env var path (if set)
//  3. Environment variables (always highest priority)
func Load() (*Config, error) {
	k := koanf.New(".")

	// Layer 1: defaults.
	if err := loadDefaultsLayer(k); err != nil {
		return nil, fmt.Errorf("config: load defaults: %w", err)
	}

	// Layer 2: optional YAML file.
	if cfgFile := stripQuotes(os.Getenv("CONFIG_FILE")); cfgFile != "" {
		if err := k.Load(file.Provider(cfgFile), yaml.Parser()); err != nil {
			return nil, fmt.Errorf("config: load file %s: %w", cfgFile, err)
		}
	}

	// Layer 3: environment variables.
	// Transform: "CROWDSEC_LAPI_URL" → "crowdsec_lapi_url".
	// ABUSEIPDB_MIN_DURATION is intentionally skipped here and handled below
	// to support both Go duration strings ("5m") and plain integer seconds ("300").
	if err := loadEnvLayer(k); err != nil {
		return nil, fmt.Errorf("config: load env: %w", err)
	}

	cfg := &Config{}
	if err := k.UnmarshalWithConf("", cfg, koanf.UnmarshalConf{Tag: "koanf"}); err != nil {
		return nil, fmt.Errorf("config: unmarshal: %w", err)
	}

	// Normalise string fields.
	cfg.LogLevel = strings.TrimSpace(strings.ToLower(cfg.LogLevel))
	cfg.LogFormat = strings.TrimSpace(strings.ToLower(cfg.LogFormat))
	cfg.LAPITLSCertPath = strings.TrimSpace(cfg.LAPITLSCertPath)
	cfg.LAPITLSKeyPath = strings.TrimSpace(cfg.LAPITLSKeyPath)
	cfg.LAPITLSCAPath = strings.TrimSpace(cfg.LAPITLSCAPath)

	// ABUSEIPDB_MIN_DURATION: accept both Go duration strings ("5m") and
	// plain integer seconds ("300") for backwards-compatibility.
	if raw := stripQuotes(os.Getenv("ABUSEIPDB_MIN_DURATION")); raw != "" {
		d, err := parseMinDuration(raw)
		if err != nil {
			return nil, err
		}
		cfg.MinDuration = d
	}

	// Legacy compat: honour STATE_DIR if DATA_DIR is not explicitly set.
	if stripQuotes(os.Getenv("DATA_DIR")) == "" && stripQuotes(os.Getenv("STATE_DIR")) != "" {
		cfg.DataDir = stripQuotes(os.Getenv("STATE_DIR"))
	}

	// Resolve secrets from files (Docker / Kubernetes secrets).
	v, err := resolveFileSecret("CROWDSEC_LAPI_KEY")
	if err != nil {
		return nil, err
	}
	if v != "" {
		cfg.LAPIKey = v
	}
	if v, err = resolveFileSecret("ABUSEIPDB_API_KEY"); err != nil {
		return nil, err
	}
	if v != "" {
		cfg.AbuseIPDBAPIKey = v
	}

	// METRICS_ENABLED=false disables the server regardless of METRICS_ADDR.
	if !cfg.MetricsEnabled {
		cfg.MetricsAddr = ""
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

func (c *Config) validate() error {
	var errs []string

	if c.LAPIURL == "" {
		errs = append(errs, "CROWDSEC_LAPI_URL is required (e.g., http://crowdsec:8080)")
	}
	hasAPIKey := strings.TrimSpace(c.LAPIKey) != ""
	hasTLSCert := c.LAPITLSCertPath != ""
	hasTLSKey := c.LAPITLSKeyPath != ""

	if hasAPIKey && (hasTLSCert || hasTLSKey) {
		errs = append(errs, "CROWDSEC_LAPI_KEY cannot be combined with mTLS cert/key; use exactly one auth mode")
	}
	if !hasAPIKey {
		if hasTLSCert != hasTLSKey {
			errs = append(errs, "CROWDSEC_LAPI_TLS_CERT_PATH and CROWDSEC_LAPI_TLS_KEY_PATH must both be set for mTLS auth")
		}
		if !hasTLSCert && !hasTLSKey {
			errs = append(errs, "either CROWDSEC_LAPI_KEY (or CROWDSEC_LAPI_KEY_FILE) or mTLS cert/key paths must be configured")
		}
	}
	if c.AbuseIPDBAPIKey == "" {
		errs = append(errs, "ABUSEIPDB_API_KEY is required (get your key at: https://www.abuseipdb.com/account/api)")
	}
	if c.DailyLimit < 1 || c.DailyLimit > maxDailyLimit {
		errs = append(errs, "ABUSEIPDB_DAILY_LIMIT must be between 1 and 50000")
	}
	if c.MinDuration < 0 {
		errs = append(errs, "ABUSEIPDB_MIN_DURATION must not be negative")
	}
	if c.PollInterval < minPollInterval {
		errs = append(errs, "POLL_INTERVAL must be at least 2s")
	}
	if c.LAPITimeout < minLAPITimeout {
		errs = append(errs, "LAPI_TIMEOUT must be at least 200ms")
	}
	if c.CooldownDuration < minCooldownDuration {
		errs = append(errs, "COOLDOWN_DURATION must be at least 1m")
	}

	// DataDir path sanitisation: reject traversal sequences and null bytes.
	if strings.Contains(c.DataDir, "..") {
		errs = append(errs, `DATA_DIR must not contain ".." (directory traversal)`)
	}
	if strings.ContainsRune(c.DataDir, 0) {
		errs = append(errs, "DATA_DIR must not contain null bytes")
	}

	if c.WorkerCount < 1 || c.WorkerCount > maxWorkerCount {
		errs = append(errs, "WORKER_COUNT must be between 1 and 64")
	}
	if c.WorkerBuffer < 1 || c.WorkerBuffer > maxWorkerBuffer {
		errs = append(errs, "WORKER_BUFFER must be between 1 and 10000")
	}
	if c.JanitorInterval < minJanitorInterval {
		errs = append(errs, "JANITOR_INTERVAL must be at least 30s")
	}
	if c.RetryCheckInterval < minRetryCheckInterval {
		errs = append(errs, "RETRY_CHECK_INTERVAL must be at least 10s")
	}
	if c.UsageMetricsInterval < minUsageMetricsInterval {
		errs = append(errs, "USAGE_METRICS_INTERVAL must be at least 10m")
	}
	if !hasAPIKey && hasTLSCert && hasTLSKey {
		if err := validateReadableFile(c.LAPITLSCertPath, "CROWDSEC_LAPI_TLS_CERT_PATH"); err != nil {
			errs = append(errs, err.Error())
		}
		if err := validateReadableFile(c.LAPITLSKeyPath, "CROWDSEC_LAPI_TLS_KEY_PATH"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if c.LAPITLSCAPath != "" {
		if err := validateReadableFile(c.LAPITLSCAPath, "CROWDSEC_LAPI_TLS_CA_CERT_PATH"); err != nil {
			errs = append(errs, err.Error())
		}
	}

	if types, err := parseDecisionTypes(c.ReportDecisionTypesRaw); err != nil {
		errs = append(errs, fmt.Sprintf("REPORT_DECISION_TYPES: %v", err))
	} else {
		c.ReportDecisionTypes = types
	}

	if c.WhitelistCIDR != "" {
		parsed, err := parseIPWhitelist(c.WhitelistCIDR)
		if err != nil {
			errs = append(errs, fmt.Sprintf("IP_WHITELIST: %v", err))
		} else {
			c.Whitelist = parsed
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("%d configuration error(s):\n  - %s", len(errs), strings.Join(errs, "\n  - "))
	}
	return nil
}

// parseIPWhitelist parses a comma-separated list of IPs and CIDRs into a slice
// of netip.Prefix. Single IPs are promoted to /32 (IPv4) or /128 (IPv6).
// Host bits in CIDR notation are masked (e.g. 192.0.2.5/24 → 192.0.2.0/24).
// IPv4-mapped IPv6 entries (::ffff:192.0.2.5) become their IPv4 form, which is
// how decision addresses are compared.
// Returns an error listing all invalid entries if any are found.
func parseIPWhitelist(raw string) ([]netip.Prefix, error) {
	parts := strings.Split(raw, ",")
	var prefixes []netip.Prefix
	var bad []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			pfx, err := parseWhitelistPrefix(p)
			if err != nil {
				bad = append(bad, p)
				continue
			}
			prefixes = append(prefixes, pfx)
		} else {
			addr, err := netip.ParseAddr(p)
			if err != nil {
				bad = append(bad, p)
				continue
			}
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("invalid entries: %s", strings.Join(bad, ", "))
	}
	return prefixes, nil
}

// mappedPrefixBits is the length of ::ffff:0:0/96, the range that holds the
// IPv4-mapped IPv6 addresses.
const mappedPrefixBits = 96

// parseWhitelistPrefix parses a CIDR with its host bits masked. A prefix of
// IPv4-mapped addresses is returned as the IPv4 prefix; one shorter than /96
// has no IPv4 form and is rejected.
func parseWhitelistPrefix(s string) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if pfx.Addr().Is4In6() {
		if pfx.Bits() < mappedPrefixBits {
			return netip.Prefix{}, fmt.Errorf("prefix %s is wider than the IPv4-mapped range", s)
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-mappedPrefixBits)
	}
	return pfx.Masked(), nil
}

// allDecisionTypes is the REPORT_DECISION_TYPES value that reports every
// decision type.
const allDecisionTypes = "*"

// parseDecisionTypes parses a comma-separated list of decision types into
// lowercase, deduplicated entries. An empty or whitespace-only value, or "*"
// alone, returns nil, meaning every type is reported. Empty entries, entries
// containing whitespace and "*" combined with other types are rejected.
func parseDecisionTypes(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == allDecisionTypes {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	types := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		t := strings.ToLower(strings.TrimSpace(p))
		switch {
		case t == "":
			return nil, fmt.Errorf("empty entry in %q; separate types with single commas, e.g. ban,captcha", raw)
		case t == allDecisionTypes:
			return nil, fmt.Errorf("%q reports every type and cannot be combined with other types", allDecisionTypes)
		case strings.ContainsFunc(t, unicode.IsSpace):
			return nil, fmt.Errorf("entry %q contains whitespace; separate types with commas, e.g. ban,captcha", t)
		case seen[t]:
			continue
		}
		seen[t] = true
		types = append(types, t)
	}
	return types, nil
}

// parseMinDuration accepts a Go duration ("5m") or whole seconds ("300").
func parseMinDuration(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		secs, intErr := strconv.ParseInt(raw, 10, 64)
		if intErr != nil {
			return 0, fmt.Errorf("ABUSEIPDB_MIN_DURATION %q is not a duration (e.g. 5m) or whole seconds (e.g. 300)", raw)
		}
		d = time.Duration(secs) * time.Second
	}
	if d < 0 {
		return 0, fmt.Errorf("ABUSEIPDB_MIN_DURATION must not be negative, got %q", raw)
	}
	return d, nil
}

// resolveFileSecret returns the value of envKey if set and non-empty.
// If envKey is unset or empty, it falls back to reading the file at
// envKey+"_FILE" (Docker / Kubernetes secrets convention).
// Returns "" when neither is set, and an error when envKey+"_FILE" is set
// but cannot be read — a mis-mounted secret should say so, not surface as a
// "key is required" error.
func resolveFileSecret(envKey string) (string, error) {
	if v := stripQuotes(os.Getenv(envKey)); v != "" {
		return v, nil
	}
	fileKey := envKey + "_FILE"
	path := stripQuotes(os.Getenv(fileKey))
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("config: %s %q could not be read: %w", fileKey, path, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func validateReadableFile(path string, envName string) error {
	info, err := statFile(path)
	if err != nil {
		return fmt.Errorf("%s file %q is not accessible: %w", envName, path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s path %q must be a file, not a directory", envName, path)
	}

	f, err := openFile(path)
	if err != nil {
		return fmt.Errorf("%s file %q is not readable: %w", envName, path, err)
	}
	_ = f.Close()
	return nil
}
