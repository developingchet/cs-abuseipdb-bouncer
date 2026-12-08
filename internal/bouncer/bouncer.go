// Package bouncer implements the main event loop that connects the CrowdSec
// LAPI to the AbuseIPDB sink via a typed decision filter pipeline.
package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/config"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/metrics"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/telemetry"
)

// Bouncer connects the CrowdSec LAPI to one or more sinks.
type Bouncer struct {
	cfg        *config.Config
	sinks      []sink.Sink
	filters    []decision.Filter // full pipeline used by processDecision (synchronous path / tests)
	preFilters []decision.Filter // pre-queue pipeline used by Run (worker pool path, no quota/cooldown)
	store      storage.Store     // bbolt-backed persistent state (daily quota + per-IP cooldown)
	stream     *csbouncer.StreamBouncer
	httpSrv    *http.Server // nil when MetricsAddr == ""
	pool       *workerPool
	telemetry  *telemetry.Counter
	health     *healthState
}

var closeShutdownTimeout = 5 * time.Second

const (
	metricsReadTimeout    = 5 * time.Second
	metricsWriteTimeout   = 10 * time.Second
	metricsIdleTimeout    = 30 * time.Second
	retryDequeueBatchSize = 50
)

// New creates a Bouncer and initialises all dependencies.
func New(cfg *config.Config, sinks []sink.Sink) (*Bouncer, error) {
	dbPath := filepath.Join(cfg.DataDir, "state.db")
	store, err := storage.Open(dbPath, cfg.DailyLimit, cfg.CooldownDuration)
	if err != nil {
		return nil, err
	}

	b := &Bouncer{
		cfg:        cfg,
		sinks:      sinks,
		filters:    buildFilters(cfg, store),
		preFilters: buildPreQueueFilters(cfg),
		store:      store,
		health:     newHealthState(cfg.PollInterval, time.Now),
	}
	if cfg.UsageMetricsEnabled {
		b.telemetry = telemetry.NewCounter()
	}

	tlsSkipVerify := cfg.TLSSkipVerify
	b.stream = &csbouncer.StreamBouncer{
		APIKey:             cfg.LAPIKey,
		APIUrl:             cfg.LAPIURL,
		CertPath:           cfg.LAPITLSCertPath,
		KeyPath:            cfg.LAPITLSKeyPath,
		CAPath:             cfg.LAPITLSCAPath,
		TickerInterval:     cfg.PollInterval.String(),
		UserAgent:          lapiUserAgent(cfg.BuildVersion),
		InsecureSkipVerify: &tlsSkipVerify,
		// Keep retrying while LAPI is unreachable at startup (e.g. CrowdSec
		// still booting) instead of exiting; /healthz turns unhealthy if it
		// never comes up.
		RetryInitialConnect: true,
	}

	if cfg.MetricsAddr != "" {
		// Health endpoints answer from in-memory state only: they never open
		// state.db or call AbuseIPDB, so probes cost no quota and cannot be
		// abused to drain it.
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.Handler())
		mux.HandleFunc("/healthz", healthHandler(b.health.live))
		mux.HandleFunc("/readyz", healthHandler(b.health.ready))
		b.httpSrv = &http.Server{
			Addr:         cfg.MetricsAddr,
			Handler:      mux,
			ReadTimeout:  metricsReadTimeout,
			WriteTimeout: metricsWriteTimeout,
			IdleTimeout:  metricsIdleTimeout,
		}
	}

	return b, nil
}

// isLoopbackAddr reports whether the listen address addr accepts connections
// from the local host only. An empty host (":9090"), a wildcard address, any
// other IP and host names other than "localhost" are reachable from the
// network.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// buildPreQueueFilters constructs the stateless pre-queue filter pipeline
// (filters 1 to 10). Quota and cooldown checks are omitted here because they
// are handled atomically inside the worker pool.
//
// Pipeline ordering rationale: stateless/cheap filters (action, scenario,
// origin, scope, value, invalid_ip, private_ip, decision_type, whitelist,
// min_duration) run first so that the majority of decisions are rejected
// before any storage I/O occurs. invalid_ip also canonicalises Value, so it
// precedes every filter and stage that reads Value as an address.
// Quota and cooldown are intentionally last in buildFilters because they
// involve storage reads and must only be charged for decisions that have
// already passed all stateless gates.
func buildPreQueueFilters(cfg *config.Config) []decision.Filter {
	filters := []decision.Filter{
		decision.ActionFilter("add"),
		decision.ScenarioExclude("impossible-travel", "impossible_travel"),
		decision.OriginAllow("crowdsec", "cscli"),
		decision.ScopeAllow("ip"),
		decision.ValueRequired(),
		decision.IPValue(),
		decision.PrivateIPReject(),
	}
	if len(cfg.ReportDecisionTypes) > 0 {
		filters = append(filters, decision.TypeAllow(cfg.ReportDecisionTypes...))
	}
	if len(cfg.Whitelist) > 0 {
		filters = append(filters, decision.WhitelistFilter(cfg.Whitelist))
	}
	filters = append(filters, decision.MinDurationFilter(cfg.MinDuration))
	return filters
}

// decisionTypesLabel formats the reported decision types for the startup log;
// "*" means every type is reported.
func decisionTypesLabel(types []string) string {
	if len(types) == 0 {
		return "*"
	}
	return strings.Join(types, ",")
}

// buildFilters constructs the full ordered filter pipeline including quota and
// cooldown checks. Kept for use by processDecision and existing unit tests.
func buildFilters(cfg *config.Config, store storage.Store) []decision.Filter {
	return []decision.Filter{
		decision.ActionFilter("add"),
		decision.ScenarioExclude("impossible-travel", "impossible_travel"),
		decision.OriginAllow("crowdsec", "cscli"),
		decision.ScopeAllow("ip"),
		decision.ValueRequired(),
		decision.IPValue(),
		decision.PrivateIPReject(),
		decision.MinDurationFilter(cfg.MinDuration),
		quotaFilter(store),
		cooldownFilter(store),
	}
}

// quotaFilter returns a Filter that rejects decisions when the daily quota
// is exhausted.
func quotaFilter(store storage.Store) decision.Filter {
	return func(d *decision.Decision) *decision.SkipReason {
		if !store.QuotaAllow() {
			return &decision.SkipReason{Filter: "quota", Detail: "daily limit reached"}
		}
		return nil
	}
}

// cooldownFilter returns a Filter that rejects decisions for IPs that were
// reported within the cooldown window.
func cooldownFilter(store storage.Store) decision.Filter {
	return func(d *decision.Decision) *decision.SkipReason {
		if !store.CooldownAllow(d.Value) {
			return &decision.SkipReason{Filter: "cooldown", Detail: "reported recently"}
		}
		return nil
	}
}

// Run starts the LAPI stream and processes decisions until ctx is cancelled.
func (b *Bouncer) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if err := b.stream.Init(); err != nil {
		return err
	}
	if b.stream.APIClient != nil && b.stream.APIClient.GetClient() != nil && b.cfg.LAPITimeout > 0 {
		b.stream.APIClient.GetClient().Timeout = b.cfg.LAPITimeout
	}

	// Start metrics / health HTTP server.
	if b.httpSrv != nil {
		if !isLoopbackAddr(b.cfg.MetricsAddr) {
			log.Warn().
				Str("addr", b.cfg.MetricsAddr).
				Msg("metrics server is reachable from other hosts and has no authentication; restrict access to the port or set METRICS_ADDR to a loopback address")
		}
		go func() {
			log.Info().Str("addr", b.cfg.MetricsAddr).Msg("metrics server listening")
			if err := b.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error().Err(err).Msg("metrics server error")
			}
		}()
	}

	// Publish initial quota reading.
	metrics.QuotaRemaining.Set(float64(b.store.QuotaRemaining()))

	log.Info().
		Int("limit", b.cfg.DailyLimit).
		Int("used_today", b.store.QuotaCount()).
		Str("cooldown", b.cfg.CooldownDuration.String()).
		Bool("precheck", b.cfg.Precheck).
		Str("min_duration", b.cfg.MinDuration.String()).
		Str("report_decision_types", decisionTypesLabel(b.cfg.ReportDecisionTypes)).
		Str("log_level", b.cfg.LogLevel).
		Int("workers", b.cfg.WorkerCount).
		Msg("bouncer started")

	// Start the worker pool before anything that submits to it.
	b.pool = newWorkerPool(ctx, b.cfg.WorkerCount, b.cfg.WorkerBuffer, b.store, b.sinks, b.telemetry, b.health)

	// Start background janitor (cooldown pruning + DB size metric).
	go runJanitor(ctx, b.store, b.cfg.JanitorInterval)

	// Start retry worker (re-submits queued decisions once their delay expires).
	// It submits to the pool, so it must exit before pool.stop closes jobCh.
	var retryDone sync.WaitGroup
	retryDone.Add(1)
	go func() {
		defer retryDone.Done()
		b.runRetryWorker(ctx)
	}()

	if b.cfg.UsageMetricsEnabled && b.telemetry != nil {
		sender := telemetry.NewSender(
			b.cfg.BuildVersion,
			time.Now().UTC(),
			b.cfg.UsageMetricsInterval,
			b.telemetry,
			telemetry.PushFunc(b.pushUsageMetrics),
		)
		go func() {
			log.Info().
				Dur("interval", b.cfg.UsageMetricsInterval).
				Msg("usage-metrics sender started")
			sender.Run(ctx)
		}()
	}

	streamErr := make(chan error, 1)
	go func() { streamErr <- b.stream.Run(ctx) }()

	err := b.consumeStream(ctx, streamErr)

	// Orderly shutdown: stop producers, then drain the pool.
	cancel()
	retryDone.Wait()
	b.pool.stop()
	log.Info().Msg("bouncer stopped")
	return err
}

// consumeStream reads decision batches from the LAPI stream until ctx is
// cancelled (returns nil) or the stream fails (returns the cause).
func (b *Bouncer) consumeStream(ctx context.Context, streamErr <-chan error) error {
	for {
		select {
		case <-ctx.Done():
			return nil

		case err := <-streamErr:
			// go-cs-bouncer returns ctx.Err() when our context ends.
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return fmt.Errorf("lapi stream stopped: %w", err)

		case data, ok := <-b.stream.Stream:
			if !ok {
				// go-cs-bouncer closes the channel after a fatal error and
				// then returns that error from Run.
				return fmt.Errorf("lapi stream closed: %w", <-streamErr)
			}
			b.health.recordLAPIPull()
			if data == nil {
				continue
			}
			b.handleStreamBatch(data)
		}
	}
}

// handleStreamBatch filters new decisions and queues the survivors.
func (b *Bouncer) handleStreamBatch(data *models.DecisionsStreamResponse) {
	for _, d := range data.New {
		if d == nil {
			continue
		}
		// The scenario is made public-safe here, where the origin is still
		// known: the report and the retry queue carry only the scenario.
		origin := ptrStr(d.Origin)
		dec := &decision.Decision{
			Action:   "add",
			Origin:   origin,
			Scenario: decision.PublicScenario(origin, ptrStr(d.Scenario)),
			Scope:    ptrStr(d.Scope),
			Value:    ptrStr(d.Value),
			Duration: ptrStr(d.Duration),
			Type:     ptrStr(d.Type),
		}

		metrics.DecisionsProcessed.Inc()

		log.Debug().
			Str("ip", dec.Value).
			Str("origin", dec.Origin).
			Str("scenario", dec.Scenario).
			Str("scope", dec.Scope).
			Str("type", dec.Type).
			Msg("decision received")

		// Apply stateless pre-queue filters.
		if reason := decision.Pipeline(b.preFilters, dec); reason != nil {
			metrics.DecisionsSkipped.WithLabelValues(reason.Filter).Inc()
			log.Debug().
				Str("ip", dec.Value).
				Str("filter", reason.Filter).
				Str("detail", reason.Detail).
				Msg("decision filtered (pre-queue)")
			continue
		}

		// Enqueue for concurrent processing.
		if !b.pool.submit(workerJob{d: dec}) {
			log.Warn().Str("ip", dec.Value).Msg("worker buffer full, decision dropped")
		}
	}

	for _, d := range data.Deleted {
		if d != nil && d.Value != nil {
			log.Debug().Str("ip", ptrStr(d.Value)).Msg("delete decision (no action required)")
		}
	}
}

func (b *Bouncer) pushUsageMetrics(pushCtx context.Context, payload telemetry.MetricsPayload) error {
	if b.stream == nil || b.stream.APIClient == nil {
		return fmt.Errorf("lapi api client is not initialized")
	}
	apiClient := b.stream.APIClient
	req, err := apiClient.PrepareRequest(pushCtx, http.MethodPost, apiClient.URLPrefix+"/usage-metrics", payload)
	if err != nil {
		return err
	}
	var out any
	_, err = apiClient.Do(pushCtx, req, &out)
	return err
}

// Close performs graceful shutdown.
func (b *Bouncer) Close() {
	if b.httpSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), closeShutdownTimeout)
		defer cancel()
		if err := b.httpSrv.Shutdown(ctx); err != nil {
			log.Warn().Err(err).Msg("metrics server shutdown error")
		}
	}
	if err := b.store.CooldownPrune(); err != nil {
		log.Warn().Err(err).Msg("final cooldown prune failed")
	}
	if err := b.store.Close(); err != nil {
		log.Warn().Err(err).Msg("store close failed")
	}
	for _, s := range b.sinks {
		if err := s.Close(); err != nil {
			log.Warn().Err(err).Str("sink", s.Name()).Msg("sink close failed")
		}
	}
}

// processDecision runs a single decision through the full filter pipeline
// (including quota/cooldown) and, if it passes, reports it to all configured
// sinks. This synchronous path is retained for unit tests in bouncer_test.go.
func (b *Bouncer) processDecision(
	ctx context.Context,
	value, origin, scenario, scope, duration *string,
	action string,
) {
	d := &decision.Decision{
		Action:   action,
		Origin:   ptrStr(origin),
		Scenario: decision.PublicScenario(ptrStr(origin), ptrStr(scenario)),
		Scope:    ptrStr(scope),
		Value:    ptrStr(value),
		Duration: ptrStr(duration),
	}

	metrics.DecisionsProcessed.Inc()

	log.Debug().
		Str("ip", d.Value).
		Str("origin", d.Origin).
		Str("scenario", d.Scenario).
		Str("scope", d.Scope).
		Str("action", d.Action).
		Msg("decision received")

	reason := decision.Pipeline(b.filters, d)
	if reason != nil {
		metrics.DecisionsSkipped.WithLabelValues(reason.Filter).Inc()
		log.Debug().
			Str("ip", d.Value).
			Str("filter", reason.Filter).
			Str("detail", reason.Detail).
			Msg("decision filtered")
		return
	}

	r := &sink.Report{
		IP:       d.Value,
		Scenario: d.Scenario,
	}

	reported := false
	for _, s := range b.sinks {
		if err := s.Report(ctx, r); err != nil {
			log.Error().Err(err).Str("sink", s.Name()).Str("ip", d.Value).Msg("report failed")
			continue
		}
		log.Info().Str("ip", d.Value).Str("sink", s.Name()).Msg("reported")
		reported = true
	}

	if reported {
		metrics.ReportsSent.Inc()
		if b.telemetry != nil {
			b.telemetry.IncProcessed()
		}
		if err := b.store.CooldownRecord(d.Value); err != nil {
			log.Warn().Err(err).Str("ip", d.Value).Msg("failed to record cooldown")
		}
		if err := b.store.QuotaRecord(); err != nil {
			log.Warn().Err(err).Msg("failed to record quota")
		}
		metrics.QuotaRemaining.Set(float64(b.store.QuotaRemaining()))
		log.Info().
			Int("daily", b.store.QuotaCount()).
			Int("limit", b.store.QuotaLimit()).
			Msg("quota updated")
	}
}

// runRetryWorker periodically flushes the retry queue, re-submitting
// rate-limited decisions once their Retry-After window has elapsed.
func (b *Bouncer) runRetryWorker(ctx context.Context) {
	b.flushRetryQueue(ctx) // drain immediately on startup in case of crash during retry window
	ticker := time.NewTicker(b.cfg.RetryCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.flushRetryQueue(ctx)
		}
	}
}

// flushRetryQueue dequeues past-due retry entries and re-submits them to the
// worker pool. The entry is deleted from bbolt before submission so the pool
// worker does not need to call back into storage on success. The loss window
// (crash between Delete and pool execution) is sub-millisecond and matches
// the risk profile of the existing in-memory channel.
func (b *Bouncer) flushRetryQueue(ctx context.Context) {
	count, err := b.store.RetryCount()
	if err != nil || count == 0 {
		return
	}
	entries, err := b.store.RetryDequeue(time.Now(), retryDequeueBatchSize)
	if err != nil {
		log.Warn().Err(err).Msg("retry worker: dequeue failed")
		return
	}
	for _, e := range entries {
		if err := b.store.RetryDelete(e.BucketKey); err != nil {
			log.Warn().Err(err).Str("ip", e.IP).Msg("retry worker: delete failed, skipping")
			continue
		}
		// Retry entries do not record the origin, and an entry queued by an
		// earlier version can still hold cscli's default reason, so it is
		// scrubbed here whatever the origin was.
		d := &decision.Decision{
			Action:   "add",
			Origin:   "crowdsec",
			Scenario: decision.ScrubDefaultReason(e.Scenario),
			Scope:    "ip",
			Value:    e.IP,
		}
		if !b.pool.submit(workerJob{d: d, isRetry: true, attempts: e.Attempts}) {
			metrics.DecisionsSkipped.WithLabelValues("retry_buffer_full").Inc()
			log.Warn().Str("ip", e.IP).Msg("retry worker: pool buffer full, decision lost")
		} else {
			metrics.RetryAttempts.Inc()
		}
	}
}

func lapiUserAgent(version string) string {
	v := strings.TrimSpace(version)
	if v == "" {
		v = "dev"
	}
	return fmt.Sprintf("cs-abuseipdb-bouncer/%s", v)
}

// ptrStr safely dereferences a *string, returning "" for nil pointers.
func ptrStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
