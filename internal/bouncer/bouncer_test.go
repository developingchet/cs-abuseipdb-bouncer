package bouncer

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/config"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/metrics"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func init() {
	// Register metrics with an isolated registry so tests don't conflict with
	// the default Prometheus registry or each other.
	metrics.RegisterWith(prometheus.NewRegistry())
}

// fakeSink records all Report calls and optionally returns an error.
type fakeSink struct {
	reports []*sink.Report
	err     error
}

func (f *fakeSink) Name() string { return "fake" }
func (f *fakeSink) Report(_ context.Context, r *sink.Report) error {
	if f.err != nil {
		return f.err
	}
	f.reports = append(f.reports, r)
	return nil
}
func (f *fakeSink) Close() error { return nil }

// newTestBouncer creates a Bouncer wired to an in-memory store and a fakeSink.
// Decisions go through it with processStreamDecision.
func newTestBouncer(t *testing.T, dailyLimit int, cooldown time.Duration) (*Bouncer, *fakeSink) {
	t.Helper()

	store := storage.NewMemStore(dailyLimit, cooldown)

	cfg := &config.Config{
		DailyLimit:       dailyLimit,
		CooldownDuration: cooldown,
		MinDuration:      0,
	}

	fs := &fakeSink{}
	b := &Bouncer{
		cfg:        cfg,
		sinks:      []sink.Sink{fs},
		preFilters: buildPreQueueFilters(cfg),
		store:      store,
	}
	return b, fs
}

// processStreamDecision delivers d as one LAPI stream batch and returns once
// the workers have handled it.
func processStreamDecision(b *Bouncer, d *models.Decision) {
	b.pool = newWorkerPool(context.Background(), 1, 4, b.store, b.sinks, b.telemetry, nil)
	b.handleStreamBatch(&models.DecisionsStreamResponse{New: models.GetDecisionsResponse{d}})
	b.pool.stop()
}

func TestProcessDecision_PassesValidDecision(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	processStreamDecision(b, streamDecision("203.0.113.42", "crowdsec", "crowdsecurity/ssh-bf"))

	require.Len(t, fs.reports, 1)
	assert.Equal(t, "203.0.113.42", fs.reports[0].IP)
	assert.Equal(t, "crowdsecurity/ssh-bf", fs.reports[0].Scenario)
}

func TestProcessDecision_FiltersPrivateIP(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	processStreamDecision(b, streamDecision("192.168.1.1", "crowdsec", "crowdsecurity/ssh-bf"))

	assert.Empty(t, fs.reports)
}

func TestProcessDecision_FiltersCAPIOrigin(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	processStreamDecision(b, streamDecision("203.0.113.42", "CAPI", "crowdsecurity/ssh-bf"))

	assert.Empty(t, fs.reports)
}

func TestProcessDecision_FiltersRangeScope(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	d := streamDecision("203.0.113.0/24", "crowdsec", "crowdsecurity/ssh-bf")
	*d.Scope = "Range"
	processStreamDecision(b, d)

	assert.Empty(t, fs.reports)
}

func TestProcessDecision_MalformedValueTouchesNoState(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	for _, v := range []string{"not-an-ip", "203.0.113.0/24", "203.0.113.256", "fe80::1%eth0"} {
		processStreamDecision(b, streamDecision(v, "crowdsec", "crowdsecurity/ssh-bf"))
		assert.True(t, b.store.CooldownAllow(v), "no cooldown for %q", v)
	}

	assert.Empty(t, fs.reports)
	assert.Equal(t, 0, b.store.QuotaCount())
}

func TestProcessDecision_ReportsCanonicalAddress(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	processStreamDecision(b, streamDecision("::ffff:203.0.113.42", "crowdsec", "crowdsecurity/ssh-bf"))

	require.Len(t, fs.reports, 1)
	assert.Equal(t, "203.0.113.42", fs.reports[0].IP)
	assert.False(t, b.store.CooldownAllow("203.0.113.42"))
}

// TestHandleStreamBatch_MalformedValuesNeverReachWorkers sends malformed
// values through the pre-queue pipeline and worker pool. They must not be
// reported or consume cooldown or quota; a valid IPv4-mapped address in the
// same batch is reported in its IPv4 form.
func TestHandleStreamBatch_MalformedValuesNeverReachWorkers(t *testing.T) {
	store := storage.NewMemStore(1000, time.Hour)
	fs := &fakeSink{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := &config.Config{}
	b := &Bouncer{
		cfg:        cfg,
		preFilters: buildPreQueueFilters(cfg),
		store:      store,
		pool:       newWorkerPool(ctx, 1, 16, store, []sink.Sink{fs}, nil, nil),
	}

	malformed := []string{"not-an-ip", "198.51.100.0/24", "999.1.1.1", "203.0.113.42:22"}
	values := append([]string{"::ffff:203.0.113.42"}, malformed...)
	batch := models.GetDecisionsResponse{}
	for i := range values {
		origin, scenario, scope, dur := "crowdsec", "crowdsecurity/ssh-bf", "Ip", "24h"
		batch = append(batch, &models.Decision{
			Value: &values[i], Origin: &origin, Scenario: &scenario, Scope: &scope, Duration: &dur,
		})
	}
	b.handleStreamBatch(&models.DecisionsStreamResponse{New: batch})
	b.pool.stop()

	require.Len(t, fs.reports, 1)
	assert.Equal(t, "203.0.113.42", fs.reports[0].IP)
	assert.Equal(t, 1, store.QuotaCount())
	for _, v := range malformed {
		assert.True(t, store.CooldownAllow(v), "no cooldown for %q", v)
	}
}

// streamDecision builds a LAPI stream decision for an IP-scoped 4h decision.
func streamDecision(value, origin, scenario string) *models.Decision {
	scope, dur := "Ip", "4h"
	return &models.Decision{
		Value: &value, Origin: &origin, Scenario: &scenario, Scope: &scope, Duration: &dur,
	}
}

func TestHandleStreamBatch_ReportedScenario(t *testing.T) {
	tests := []struct {
		name     string
		origin   string
		scenario string
		want     string
	}{
		{"cscli default reason", "cscli", "manual 'ban' from 'web-01'", decision.ManualReason},
		{"cscli default reason for captcha", "cscli", "manual 'captcha' from 'localhost'", decision.ManualReason},
		{"cscli operator reason", "cscli", "manual ban", "manual ban"},
		{"crowdsec scenario", "crowdsec", "crowdsecurity/ssh-bf", "crowdsecurity/ssh-bf"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := storage.NewMemStore(1000, time.Hour)
			fs := &fakeSink{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			cfg := &config.Config{}
			b := &Bouncer{
				cfg:        cfg,
				preFilters: buildPreQueueFilters(cfg),
				store:      store,
				pool:       newWorkerPool(ctx, 1, 4, store, []sink.Sink{fs}, nil, nil),
			}
			batch := models.GetDecisionsResponse{streamDecision("203.0.113.42", tt.origin, tt.scenario)}
			b.handleStreamBatch(&models.DecisionsStreamResponse{New: batch})
			b.pool.stop()

			require.Len(t, fs.reports, 1)
			assert.Equal(t, tt.want, fs.reports[0].Scenario)
		})
	}
}

// TestHandleStreamBatch_RetryQueueHoldsNeutralReason checks that a manual
// decision with cscli's default reason that is queued for retry is stored
// with the neutral reason, since the retry queue does not keep the origin.
func TestHandleStreamBatch_RetryQueueHoldsNeutralReason(t *testing.T) {
	store := storage.NewMemStore(1000, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := &config.Config{}
	rl := &rateLimitSink{retryAfter: 30 * time.Second}
	b := &Bouncer{
		cfg:        cfg,
		preFilters: buildPreQueueFilters(cfg),
		store:      store,
		pool:       newWorkerPool(ctx, 1, 4, store, []sink.Sink{rl}, nil, nil),
	}
	batch := models.GetDecisionsResponse{streamDecision("203.0.113.42", "cscli", "manual 'ban' from 'web-01'")}
	b.handleStreamBatch(&models.DecisionsStreamResponse{New: batch})
	b.pool.stop()

	entries, err := store.RetryDequeue(time.Now().Add(time.Hour), 10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, decision.ManualReason, entries[0].Scenario)
}

func TestProcessDecision_ManualDefaultReasonReportedNeutral(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	processStreamDecision(b, streamDecision("203.0.113.42", "cscli", "manual 'ban' from 'web-01'"))

	require.Len(t, fs.reports, 1)
	assert.Equal(t, decision.ManualReason, fs.reports[0].Scenario)
}

func TestProcessDecision_FiltersImpossibleTravel(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	processStreamDecision(b, streamDecision("203.0.113.42", "crowdsec", "crowdsecurity/impossible-travel"))

	assert.Empty(t, fs.reports)
}

func TestProcessDecision_CooldownPreventsDuplicate(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	// First report should succeed.
	processStreamDecision(b, streamDecision("203.0.113.42", "crowdsec", "crowdsecurity/ssh-bf"))
	require.Len(t, fs.reports, 1)

	// Second report within cooldown window should be suppressed.
	processStreamDecision(b, streamDecision("203.0.113.42", "crowdsec", "crowdsecurity/ssh-bf"))
	assert.Len(t, fs.reports, 1)
}

func TestProcessDecision_QuotaExhausted(t *testing.T) {
	b, fs := newTestBouncer(t, 1, 1*time.Second) // cooldown of 1s so IPs don't block each other

	// First report consumes the entire daily quota.
	processStreamDecision(b, streamDecision("203.0.113.1", "crowdsec", "crowdsecurity/ssh-bf"))
	require.Len(t, fs.reports, 1)

	// Sleep past cooldown so IP isn't blocked by cooldown filter.
	time.Sleep(1100 * time.Millisecond)

	// Second IP should be blocked by quota filter.
	processStreamDecision(b, streamDecision("203.0.113.2", "crowdsec", "crowdsecurity/ssh-bf"))
	assert.Len(t, fs.reports, 1, "quota exhausted: second report should be filtered")
}

func TestProcessDecision_NilPointers(t *testing.T) {
	b, fs := newTestBouncer(t, 1000, time.Minute)

	// Should not panic on nil pointer inputs.
	assert.NotPanics(t, func() {
		processStreamDecision(b, &models.Decision{})
	})
	assert.Empty(t, fs.reports)
}

func TestBuildPreQueueFilters_MinDuration(t *testing.T) {
	tests := []struct {
		name      string
		minimum   time.Duration
		poll      time.Duration
		remaining string
		reported  bool
	}{
		{"just issued", 4 * time.Hour, 10 * time.Second, "4h0m0s", true},
		{"delivered by the next poll", 4 * time.Hour, 10 * time.Second, "3h59m45s", true},
		{"longest accepted delay", 4 * time.Hour, 10 * time.Second, "3h59m40s", true},
		{"shorter than the minimum", 4 * time.Hour, 10 * time.Second, "3h59m39s", false},
		{"longer poll interval", 4 * time.Hour, time.Minute, "3h58m50s", true},
		{"delay capped at half the minimum", time.Minute, 5 * time.Minute, "30s", true},
		{"below half the minimum", time.Minute, 5 * time.Minute, "29s", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{MinDuration: tt.minimum, PollInterval: tt.poll, LAPITimeout: 10 * time.Second}
			reason := decision.Pipeline(buildPreQueueFilters(cfg), &decision.Decision{
				Action: "add", Origin: "crowdsec", Scenario: "crowdsecurity/ssh-bf",
				Scope: "Ip", Type: "ban", Value: "203.0.113.42", Duration: tt.remaining,
			})
			if tt.reported {
				assert.Nil(t, reason)
				return
			}
			require.NotNil(t, reason)
			assert.Equal(t, "min_duration", reason.Filter)
		})
	}
}

func TestBuildPreQueueFilters_Whitelist(t *testing.T) {
	validDec := func(ip string) *decision.Decision {
		return &decision.Decision{
			Action:   "add",
			Origin:   "crowdsec",
			Scenario: "crowdsecurity/ssh-bf",
			Scope:    "Ip",
			Value:    ip,
			Duration: "1h",
		}
	}

	t.Run("whitelisted IP is skipped", func(t *testing.T) {
		cfg := &config.Config{
			Whitelist: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}
		filters := buildPreQueueFilters(cfg)
		reason := decision.Pipeline(filters, validDec("203.0.113.42"))
		require.NotNil(t, reason)
		assert.Equal(t, "whitelist", reason.Filter)
	})

	t.Run("non-whitelisted IP passes", func(t *testing.T) {
		cfg := &config.Config{
			Whitelist: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		}
		filters := buildPreQueueFilters(cfg)
		reason := decision.Pipeline(filters, validDec("8.8.8.8"))
		assert.Nil(t, reason)
	})

	t.Run("IPv4-mapped whitelist entry matches", func(t *testing.T) {
		t.Setenv("CROWDSEC_LAPI_URL", "http://127.0.0.1:8080")
		t.Setenv("CROWDSEC_LAPI_KEY", "test-key")
		t.Setenv("ABUSEIPDB_API_KEY", "test-key")
		t.Setenv("IP_WHITELIST", "::ffff:203.0.113.42")
		cfg, err := config.Load()
		require.NoError(t, err)
		filters := buildPreQueueFilters(cfg)
		for _, ip := range []string{"203.0.113.42", "::ffff:203.0.113.42"} {
			reason := decision.Pipeline(filters, validDec(ip))
			require.NotNil(t, reason, ip)
			assert.Equal(t, "whitelist", reason.Filter)
		}
	})

	t.Run("empty whitelist does not filter any IP", func(t *testing.T) {
		cfg := &config.Config{} // Whitelist is nil — filter not added
		filters := buildPreQueueFilters(cfg)
		reason := decision.Pipeline(filters, validDec("203.0.113.42"))
		assert.Nil(t, reason)
	})
}

func TestBuildPreQueueFilters_DecisionTypes(t *testing.T) {
	dec := func(typ string) *decision.Decision {
		return &decision.Decision{
			Action:   "add",
			Origin:   "crowdsec",
			Scenario: "crowdsecurity/ssh-bf",
			Scope:    "Ip",
			Value:    "203.0.113.42",
			Duration: "1h",
			Type:     typ,
		}
	}
	tests := []struct {
		name       string
		types      []string
		typ        string
		wantFilter string
	}{
		{"unset reports ban", nil, "ban", ""},
		{"unset reports captcha", nil, "captcha", ""},
		{"unset reports throttle", nil, "throttle", ""},
		{"ban only reports ban", []string{"ban"}, "ban", ""},
		{"ban only skips captcha", []string{"ban"}, "captcha", "decision_type"},
		{"ban only skips throttle", []string{"ban"}, "throttle", "decision_type"},
		{"ban and captcha reports captcha", []string{"ban", "captcha"}, "captcha", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filters := buildPreQueueFilters(&config.Config{ReportDecisionTypes: tt.types})
			reason := decision.Pipeline(filters, dec(tt.typ))
			if tt.wantFilter == "" {
				assert.Nil(t, reason)
				return
			}
			require.NotNil(t, reason)
			assert.Equal(t, tt.wantFilter, reason.Filter)
		})
	}
}

// TestHandleStreamBatch_DecisionTypeFilter checks that the stream decision's
// type reaches the filter and that skipped types are counted under
// filter="decision_type".
func TestHandleStreamBatch_DecisionTypeFilter(t *testing.T) {
	store := storage.NewMemStore(1000, time.Hour)
	fs := &fakeSink{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := &config.Config{ReportDecisionTypes: []string{"ban"}}
	b := &Bouncer{
		cfg:        cfg,
		preFilters: buildPreQueueFilters(cfg),
		store:      store,
		pool:       newWorkerPool(ctx, 1, 16, store, []sink.Sink{fs}, nil, nil),
	}

	skipped := metrics.DecisionsSkipped.WithLabelValues("decision_type")
	before := testutil.ToFloat64(skipped)

	values := []string{"203.0.113.42", "203.0.113.43", "203.0.113.44"}
	types := []string{"ban", "captcha", "throttle"}
	batch := models.GetDecisionsResponse{}
	for i := range values {
		origin, scenario, scope, dur := "crowdsec", "crowdsecurity/ssh-bf", "Ip", "4h"
		batch = append(batch, &models.Decision{
			Value: &values[i], Origin: &origin, Scenario: &scenario, Scope: &scope, Duration: &dur, Type: &types[i],
		})
	}
	b.handleStreamBatch(&models.DecisionsStreamResponse{New: batch})
	b.pool.stop()

	require.Len(t, fs.reports, 1)
	assert.Equal(t, "203.0.113.42", fs.reports[0].IP)
	assert.Equal(t, before+2, testutil.ToFloat64(skipped))
	assert.Equal(t, 1, store.QuotaCount())
}

func TestDecisionTypesLabel(t *testing.T) {
	assert.Equal(t, "*", decisionTypesLabel(nil))
	assert.Equal(t, "ban", decisionTypesLabel([]string{"ban"}))
	assert.Equal(t, "ban,captcha", decisionTypesLabel([]string{"ban", "captcha"}))
}

func TestPtrStr(t *testing.T) {
	s := "hello"
	assert.Equal(t, "hello", ptrStr(&s))
	assert.Equal(t, "", ptrStr(nil))
}

// TestBouncer_Close_StopsMetricsServer verifies that bouncer.Close() shuts
// down the Prometheus HTTP server so no goroutine leak occurs.
func TestBouncer_Close_StopsMetricsServer(t *testing.T) {
	// Find a free ephemeral port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	_ = ln.Close() // release port so the real server can bind

	store := storage.NewMemStore(1000, time.Minute)
	cfg := &config.Config{
		DailyLimit:       1000,
		CooldownDuration: time.Minute,
		MetricsAddr:      addr,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	srv := &http.Server{Addr: addr, Handler: mux}
	b := &Bouncer{cfg: cfg, store: store, httpSrv: srv}

	go func() { _ = srv.ListenAndServe() }()

	// Wait for the server to become reachable.
	require.Eventually(t, func() bool {
		resp, err := http.Get("http://" + addr + "/healthz") //nolint:noctx
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 2*time.Second, 10*time.Millisecond, "metrics server did not start in time")

	// Close the bouncer; this must drain and stop the HTTP server.
	b.Close()

	// The server must no longer accept new connections.
	_, err = http.Get("http://" + addr + "/healthz") //nolint:noctx
	assert.Error(t, err, "metrics server must be unreachable after Close()")
}

func TestBouncer_MetricsServer_PortInUse_DoesNotPanic(t *testing.T) {
	// Pre-occupy a random ephemeral port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	addr := ln.Addr().String()

	store := storage.NewMemStore(1000, time.Minute)
	cfg := &config.Config{
		DailyLimit:       1000,
		CooldownDuration: time.Minute,
		MetricsAddr:      addr,
	}
	srv := &http.Server{Addr: addr, Handler: http.NewServeMux()}
	b := &Bouncer{cfg: cfg, store: store, httpSrv: srv}

	errCh := make(chan error, 1)
	go func() {
		// Mirror what Run() does: goroutine exits silently on non-ErrServerClosed errors.
		if e := b.httpSrv.ListenAndServe(); e != nil && e != http.ErrServerClosed {
			errCh <- e
		}
	}()

	select {
	case listenErr := <-errCh:
		// Goroutine must exit with an error, not panic.
		require.Error(t, listenErr)
		// Main logic is unaffected: store must still be operational.
		assert.True(t, b.store.QuotaAllow(), "quota allow must survive metrics server failure")
	case <-time.After(2 * time.Second):
		t.Fatal("expected metrics server to fail immediately with EADDRINUSE")
	}
	_ = srv.Close()
}
