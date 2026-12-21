package bouncer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/metrics"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/telemetry"
)

// errSink returns err from every Report call.
type errSink struct{ err error }

func (s *errSink) Name() string                               { return "err" }
func (s *errSink) Report(context.Context, *sink.Report) error { return s.err }
func (s *errSink) Close() error                               { return nil }

func newOutcomePool(store storage.Store, s sink.Sink) *workerPool {
	return &workerPool{
		store:  store,
		sinks:  []sink.Sink{s},
		health: newHealthState(time.Second, time.Now),
	}
}

func dueRetries(t *testing.T, store storage.Store) []storage.RetryRecord {
	t.Helper()
	recs, err := store.RetryDequeue(time.Now().Add(365*24*time.Hour), 10)
	require.NoError(t, err)
	return recs
}

// dueRetryJob queues rec as due and returns the job the retry worker submits
// for it.
func dueRetryJob(t *testing.T, store storage.Store, rec storage.RetryRecord) workerJob {
	t.Helper()
	require.NoError(t, store.RetryEnqueue(rec, time.Now().Add(-time.Second)))
	return workerJob{
		d:            &decision.Decision{Value: rec.IP, Scenario: rec.Scenario, Type: rec.Type},
		isRetry:      true,
		attempts:     rec.Attempts,
		chargedOn:    rec.ChargedOn,
		decisionKeys: rec.DecisionKeys,
	}
}

func TestProcessJob_TransientFailure_QueuedWithAttempts(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: errors.New("connection refused")})

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.10")})

	recs := dueRetries(t, store)
	require.Len(t, recs, 1)
	assert.Equal(t, "203.0.113.10", recs[0].IP)
	assert.Equal(t, 1, recs[0].Attempts)
	assert.EqualValues(t, 1, p.health.sinkFailures.Load())
}

func TestProcessJob_RetryCarriesAttempts(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: errors.New("503")})

	p.processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{IP: "203.0.113.11", Attempts: 3}))

	recs := dueRetries(t, store)
	require.Len(t, recs, 1)
	assert.Equal(t, 4, recs[0].Attempts)
}

func TestProcessJob_RetryExhausted_Dropped(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: errors.New("503")})
	before := testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("retry_exhausted"))

	require.NoError(t, store.MarkDecisionsHandled(map[string]time.Time{"uuid:7b1c": time.Now().Add(time.Hour)}))

	p.processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{
		IP: "203.0.113.12", Attempts: maxDeliveryAttempts - 1, DecisionKeys: []string{"uuid:7b1c"},
	}))
	assert.False(t, store.DecisionHandled("uuid:7b1c"), "an undelivered decision is reported after a restart")

	assert.Empty(t, dueRetries(t, store))
	assert.Equal(t, before+1, testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("retry_exhausted")))
}

func TestProcessJob_Duplicate_NotRetriedNotCounted(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: sink.ErrDuplicate})
	sentBefore := testutil.ToFloat64(metrics.ReportsSent)
	dupBefore := testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("duplicate"))

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.13")})

	assert.Empty(t, dueRetries(t, store))
	assert.Equal(t, sentBefore, testutil.ToFloat64(metrics.ReportsSent))
	assert.Equal(t, dupBefore+1, testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("duplicate")))
	assert.EqualValues(t, 0, p.health.sinkFailures.Load())
}

func TestProcessJob_Whitelisted_SkippedNotCounted(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: sink.ErrWhitelisted})
	p.counter = telemetry.NewCounter()
	sentBefore := testutil.ToFloat64(metrics.ReportsSent)
	skipBefore := testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("abuseipdb_whitelisted"))

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.17")})

	assert.Equal(t, 0, store.QuotaCount(), "the admitted quota unit is returned")
	assert.False(t, store.CooldownAllow("203.0.113.17"), "the cooldown stays")
	assert.Empty(t, dueRetries(t, store))
	assert.Equal(t, sentBefore, testutil.ToFloat64(metrics.ReportsSent))
	assert.Equal(t, skipBefore+1, testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("abuseipdb_whitelisted")))
	assert.EqualValues(t, 0, p.counter.Processed())
	assert.EqualValues(t, 0, p.health.sinkFailures.Load())
}

// releaseErrStore fails QuotaRelease and otherwise behaves like MemStore.
type releaseErrStore struct{ *storage.MemStore }

func (s releaseErrStore) QuotaRelease() error { return errors.New("disk full") }

func TestProcessJob_Whitelisted_ReleaseFailureKeepsUnit(t *testing.T) {
	store := releaseErrStore{storage.NewMemStore(100, time.Minute)}
	p := newOutcomePool(store, &errSink{err: sink.ErrWhitelisted})

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.18")})

	assert.Equal(t, 1, store.QuotaCount())
	assert.EqualValues(t, 0, p.health.sinkFailures.Load())
}

func TestProcessJob_Permanent_Dropped(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: sink.ErrPermanent{Err: errors.New("422")}})
	before := testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("rejected"))

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.14")})

	assert.Empty(t, dueRetries(t, store))
	assert.Equal(t, before+1, testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues("rejected")))
}

func TestProcessJob_Unauthorized_CountsAsFailureAndRetries(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: sink.ErrUnauthorized})

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.15")})

	assert.Len(t, dueRetries(t, store), 1)
	assert.EqualValues(t, 1, p.health.sinkFailures.Load())
}

func TestProcessJob_ShutdownInterruption_Queued(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: context.Canceled})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	p.processJob(ctx, workerJob{d: makeDecision("203.0.113.16")})

	recs := dueRetries(t, store)
	require.Len(t, recs, 1)
	assert.EqualValues(t, 0, p.health.sinkFailures.Load(), "shutdown is not an upstream failure")
}

func TestProcessJob_RateLimitUsesRetryAfter(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &rateLimitSink{retryAfter: time.Hour})

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.17")})

	due, err := store.RetryDequeue(time.Now().Add(59*time.Minute), 10)
	require.NoError(t, err)
	assert.Empty(t, due, "must not be due before Retry-After")
	assert.Len(t, dueRetries(t, store), 1)
}

func TestProcessJob_Success_ResetsFailuresAndStampsMetric(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &countingSink{})
	p.health.recordSinkFailure()

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.18")})

	assert.EqualValues(t, 0, p.health.sinkFailures.Load())
	assert.Greater(t, testutil.ToFloat64(metrics.LastReportSuccess), float64(0))
}

func TestTransientRetryDelay(t *testing.T) {
	assert.Equal(t, time.Minute, transientRetryDelay(1))
	assert.Equal(t, 2*time.Minute, transientRetryDelay(2))
	assert.Equal(t, 16*time.Minute, transientRetryDelay(5))
	assert.Equal(t, retryMaxDelay, transientRetryDelay(50))
}
