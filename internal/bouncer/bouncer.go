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
	preFilters []decision.Filter // pre-queue pipeline (stateless; the workers check cooldown and quota)
	// retryFilters are the checks repeated before a queued decision is sent.
	retryFilters []decision.Filter
	store        storage.Store // bbolt-backed persistent state (quota, cooldowns, retry queue, handled decisions)
	stream       *csbouncer.StreamBouncer
	httpSrv      *http.Server // nil when MetricsAddr == ""
	pool         *workerPool
	telemetry    *telemetry.Counter
	health       *healthState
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
		cfg:          cfg,
		sinks:        sinks,
		preFilters:   buildPreQueueFilters(cfg),
		retryFilters: buildRetryFilters(cfg),
		store:        store,
		health:       newHealthState(cfg.PollInterval, time.Now),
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
	filters = append(filters, decision.MinDurationFilter(cfg.MinDuration, maxDeliveryDelay(cfg)))
	return filters
}

// buildRetryFilters constructs the checks a queued decision must pass again
// before it is sent, because the configuration can have changed since it was
// queued and a published report cannot be deleted. The duration is not checked:
// the time a decision has left always shrinks while it is queued.
func buildRetryFilters(cfg *config.Config) []decision.Filter {
	filters := []decision.Filter{decision.PrivateIPReject()}
	if len(cfg.ReportDecisionTypes) > 0 {
		typeAllow := decision.TypeAllow(cfg.ReportDecisionTypes...)
		filters = append(filters, func(d *decision.Decision) *decision.SkipReason {
			if d.Type == "" {
				// Queued by a version that did not store the type. It passed
				// the filter when it was queued.
				return nil
			}
			return typeAllow(d)
		})
	}
	if len(cfg.Whitelist) > 0 {
		filters = append(filters, decision.WhitelistFilter(cfg.Whitelist))
	}
	return filters
}

// maxDeliveryDelay returns how much of its length a decision can lose before
// the bouncer receives it: it waits for the next poll, and the LAPI may take
// the whole request timeout to answer. The result never exceeds half of
// ABUSEIPDB_MIN_DURATION, so a long poll interval does not switch a short
// minimum off.
func maxDeliveryDelay(cfg *config.Config) time.Duration {
	return min(cfg.PollInterval+cfg.LAPITimeout, cfg.MinDuration/2)
}

// decisionTypesLabel formats the reported decision types for the startup log;
// "*" means every type is reported.
func decisionTypesLabel(types []string) string {
	if len(types) == 0 {
		return "*"
	}
	return strings.Join(types, ",")
}

// Run starts the LAPI stream and processes decisions until ctx is cancelled.
func (b *Bouncer) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if err := b.stream.Init(); err != nil {
		return err
	}
	if b.stream.APIClient != nil && b.stream.APIClient.GetClient() != nil {
		client := b.stream.APIClient.GetClient()
		client.Transport = fullStreamTransport{base: client.Transport}
		// The library's transport adds the LAPI key to every request, one that
		// follows a redirect to another host included.
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if b.cfg.LAPITimeout > 0 {
			client.Timeout = b.cfg.LAPITimeout
		}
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

	// Retries that became too old while the bouncer was stopped are dropped
	// before the retry worker and the stream start: they must not be sent, and
	// a decision the LAPI still lists then counts as not reported yet.
	if err := b.store.RetryPrune(time.Now().Add(-retryMaxOverdue)); err != nil {
		log.Warn().Err(err).Msg("startup retry prune failed")
	}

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

// handleStreamBatch filters new decisions and queues the survivors, one job per
// address: the cooldown allows a single report anyway, and repeats must not take
// buffer slots from other addresses.
func (b *Bouncer) handleStreamBatch(data *models.DecisionsStreamResponse) {
	now := time.Now()
	var jobs []workerJob
	jobIndex := make(map[string]int) // address -> index in jobs
	for _, d := range data.New {
		if d == nil {
			continue
		}
		// The scenario is made public-safe here, where the origin is still
		// known: the report and the retry queue carry only the scenario.
		origin := ptrStr(d.Origin)
		duration := ptrStr(d.Duration)
		dec := &decision.Decision{
			ID:         d.ID,
			UUID:       d.UUID,
			Action:     "add",
			Origin:     origin,
			Scenario:   decision.PublicScenario(origin, ptrStr(d.Scenario)),
			Scope:      ptrStr(d.Scope),
			Value:      ptrStr(d.Value),
			Duration:   duration,
			Type:       ptrStr(d.Type),
			ReceivedAt: now,
			EndsAt:     now.Add(decision.ParseGoDuration(duration)),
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

		// The first poll after a start returns every active decision, also
		// those an earlier run has already dealt with.
		if key := dec.Key(); key != "" && b.store.DecisionHandled(key) {
			metrics.DecisionsSkipped.WithLabelValues("already_handled").Inc()
			log.Debug().Str("ip", dec.Value).Msg("decision filtered (already handled)")
			continue
		}

		// The filters have replaced Value with the canonical address.
		if i, ok := jobIndex[dec.Value]; ok {
			jobs[i].add(dec)
			continue
		}
		jobIndex[dec.Value] = len(jobs)
		jobs = append(jobs, workerJob{d: dec})
	}

	// Enqueue for concurrent processing.
	for _, job := range jobs {
		if !b.pool.submit(job) {
			log.Warn().Str("ip", job.d.Value).Msg("worker buffer full, decision dropped")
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

// runRetryWorker periodically flushes the retry queue, re-submitting
// rate-limited decisions once their Retry-After window has elapsed.
func (b *Bouncer) runRetryWorker(ctx context.Context) {
	b.flushRetryQueue() // drain immediately on startup in case of crash during retry window
	ticker := time.NewTicker(b.cfg.RetryCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.flushRetryQueue()
		}
	}
}

// flushRetryQueue submits due retry entries to the worker pool. An entry stays
// in the store until a worker knows its outcome, so neither a full queue nor a
// crash loses it. Entries that fail the retry filters are dropped.
func (b *Bouncer) flushRetryQueue() {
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
		// Retry entries do not record the origin, and an entry queued by an
		// earlier version can still hold cscli's default reason, so it is
		// scrubbed here whatever the origin was.
		d := &decision.Decision{
			Action:     "add",
			Origin:     "crowdsec",
			Scenario:   decision.ScrubDefaultReason(e.Scenario),
			Scope:      "ip",
			Value:      e.IP,
			Type:       e.Type,
			ReceivedAt: e.ReceivedAt,
		}
		if reason := decision.Pipeline(b.retryFilters, d); reason != nil {
			b.dropFilteredRetry(e, reason)
			continue
		}
		job := workerJob{d: d, isRetry: true, attempts: e.Attempts, chargedOn: e.ChargedOn, decisionKeys: e.DecisionKeys}
		if !b.pool.submitRetry(job) {
			log.Debug().Msg("retry worker: worker buffer full, the remaining retries wait for the next check")
			return
		}
	}
}

// dropFilteredRetry removes a queued decision that the current configuration
// does not allow to be reported.
func (b *Bouncer) dropFilteredRetry(e storage.RetryRecord, reason *decision.SkipReason) {
	if err := b.store.RetryDrop(e.BucketKey); err != nil {
		log.Warn().Err(err).Str("ip", e.IP).Msg("retry worker: could not drop a filtered decision")
		return
	}
	metrics.DecisionsSkipped.WithLabelValues(reason.Filter).Inc()
	log.Info().
		Str("ip", e.IP).
		Str("filter", reason.Filter).
		Str("detail", reason.Detail).
		Msg("queued decision dropped")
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
