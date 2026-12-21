package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/config"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/metrics"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
)

func yesterday() string { return storage.QuotaDate(time.Now().Add(-24 * time.Hour)) }

func skipped(filter string) float64 {
	return testutil.ToFloat64(metrics.DecisionsSkipped.WithLabelValues(filter))
}

func retryCount(t *testing.T, store storage.Store) int {
	t.Helper()
	n, err := store.RetryCount()
	require.NoError(t, err)
	return n
}

// blockingSink signals every Report call on started and holds it until
// release is closed.
type blockingSink struct {
	countingSink
	started chan struct{}
	release chan struct{}
}

func (s *blockingSink) Report(ctx context.Context, r *sink.Report) error {
	s.started <- struct{}{}
	<-s.release
	return s.countingSink.Report(ctx, r)
}

func TestFlushRetryQueue_AppliesCurrentFilters(t *testing.T) {
	cfg := &config.Config{
		ReportDecisionTypes: []string{"ban"},
		Whitelist:           []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")},
	}
	tests := []struct {
		name   string
		rec    storage.RetryRecord
		filter string // "" = reported
	}{
		{"whitelisted since it was queued", storage.RetryRecord{IP: "203.0.113.1", Type: "ban"}, "whitelist"},
		{"mapped address on the whitelist", storage.RetryRecord{IP: "::ffff:203.0.113.1", Type: "ban"}, "whitelist"},
		{"type no longer reported", storage.RetryRecord{IP: "203.0.113.42", Type: "captcha"}, "decision_type"},
		{"private address", storage.RetryRecord{IP: "10.0.0.1", Type: "ban"}, "private_ip"},
		{"not an address", storage.RetryRecord{IP: "nonsense", Type: "ban"}, "invalid_ip"},
		{"passes", storage.RetryRecord{IP: "203.0.113.42", Type: "BAN"}, ""},
		{"entry without a type", storage.RetryRecord{IP: "203.0.113.42"}, ""},
		{"entry without a type, whitelisted", storage.RetryRecord{IP: "203.0.113.1"}, "whitelist"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := storage.NewMemStore(100, time.Minute)
			cs := &countingSink{}
			b := buildTestBouncer(store, []sink.Sink{cs})
			b.retryFilters = buildRetryFilters(cfg)
			require.NoError(t, store.RetryEnqueue(tt.rec, time.Now().Add(-time.Second)))
			before := skipped(tt.filter)

			b.flushRetryQueue()
			b.pool.stop()

			assert.Zero(t, retryCount(t, store))
			if tt.filter == "" {
				assert.Equal(t, 1, cs.count())
				return
			}
			assert.Zero(t, cs.count())
			assert.Equal(t, before+1, skipped(tt.filter))
		})
	}
}

// retryDropErrStore fails RetryDrop and otherwise behaves like MemStore.
type retryDropErrStore struct{ *storage.MemStore }

func (retryDropErrStore) RetryDrop(string) error { return errors.New("disk full") }

func TestFlushRetryQueue_FilteredEntryIsNotSentWhenDropFails(t *testing.T) {
	store := retryDropErrStore{storage.NewMemStore(100, time.Minute)}
	cs := &countingSink{}
	b := buildTestBouncer(store, []sink.Sink{cs})
	b.retryFilters = buildRetryFilters(&config.Config{Whitelist: []netip.Prefix{netip.MustParsePrefix("203.0.113.42/32")}})
	require.NoError(t, store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42"}, time.Now().Add(-time.Second)))

	b.flushRetryQueue()
	b.pool.stop()

	assert.Zero(t, cs.count())
}

func TestFlushRetryQueue_FullBufferKeepsEntries(t *testing.T) {
	const due, workers, buffer = 50, 4, 10
	store := storage.NewMemStore(1000, time.Minute)
	bs := &blockingSink{started: make(chan struct{}, due), release: make(chan struct{})}
	b := &Bouncer{cfg: &config.Config{}, store: store}
	b.pool = newWorkerPool(context.Background(), workers, buffer, store, []sink.Sink{bs}, nil, nil)
	for i := 0; i < due; i++ {
		rec := storage.RetryRecord{IP: fmt.Sprintf("203.0.113.%d", i), Attempts: 1}
		require.NoError(t, store.RetryEnqueue(rec, time.Now().Add(-time.Second)))
	}
	bufferFull := skipped("buffer_full")

	b.flushRetryQueue()
	for i := 0; i < workers; i++ {
		<-bs.started
	}
	assert.Equal(t, due, retryCount(t, store), "an entry stays until its report is done")
	b.flushRetryQueue()
	assert.Equal(t, bufferFull, skipped("buffer_full"), "a postponed retry is not a dropped decision")

	close(bs.release)
	require.Eventually(t, func() bool {
		b.flushRetryQueue()
		return retryCount(t, store) == 0
	}, 5*time.Second, 5*time.Millisecond)
	b.pool.stop()
	assert.Equal(t, due, bs.count(), "every decision is reported exactly once")
}

// With one worker, one entry is being sent and the other waits in the buffer.
func TestFlushRetryQueue_SubmittedEntryIsNotSubmittedTwice(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	bs := &blockingSink{started: make(chan struct{}, 10), release: make(chan struct{})}
	b := buildTestBouncer(store, []sink.Sink{bs})
	for _, ip := range []string{"203.0.113.42", "203.0.113.43"} {
		require.NoError(t, store.RetryEnqueue(storage.RetryRecord{IP: ip}, time.Now().Add(-time.Second)))
	}

	b.flushRetryQueue()
	<-bs.started
	b.flushRetryQueue()
	assert.Len(t, b.pool.jobCh, 1)
	close(bs.release)
	b.pool.stop()

	assert.Equal(t, 2, bs.count())
}

func TestProcessJob_FreshReportEndsQueuedRetry(t *testing.T) {
	for name, outcome := range map[string]error{"reported": nil, "duplicate": sink.ErrDuplicate} {
		t.Run(name, func(t *testing.T) {
			store := storage.NewMemStore(100, time.Minute)
			p := newOutcomePool(store, &errSink{err: outcome})
			require.NoError(t, store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Attempts: 5}, time.Now().Add(time.Hour)))

			p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.42")})

			assert.Zero(t, retryCount(t, store))
		})
	}
}

// A retry can wait in the job queue while a newer decision for the IP is
// reported. Its entry is gone by the time a worker picks it up.
func TestProcessJob_RetryWithoutEntryIsNotSent(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	cs := &countingSink{}
	p := newOutcomePool(store, cs)
	job := dueRetryJob(t, store, storage.RetryRecord{IP: "203.0.113.42", Attempts: 1})

	p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.42")})
	p.processJob(context.Background(), job)

	assert.Equal(t, 1, cs.count())
	assert.Equal(t, 1, store.QuotaCount())
}

// The cooldown of the first attempt has expired by the time the retry is sent.
func TestProcessJob_RetryOutcomeStartsCooldown(t *testing.T) {
	tests := []struct {
		name     string
		outcome  error
		cooldown bool
	}{
		{"accepted", nil, true},
		{"duplicate", sink.ErrDuplicate, true},
		{"rejected", sink.ErrPermanent{Err: errors.New("422")}, false},
		{"failed", errors.New("503"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := storage.NewMemStore(100, time.Hour)
			p := newOutcomePool(store, &errSink{err: tt.outcome})
			p.processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{IP: "203.0.113.42", Attempts: 1}))
			assert.Equal(t, tt.cooldown, !store.CooldownAllow("203.0.113.42"))

			cs := &countingSink{}
			p.sinks = []sink.Sink{cs}
			p.processJob(context.Background(), workerJob{d: makeDecision("203.0.113.42")})
			assert.Equal(t, !tt.cooldown, cs.count() == 1, "a new decision right after the retry")
		})
	}
}

// cooldownErrStore fails CooldownRecord and otherwise behaves like MemStore.
type cooldownErrStore struct{ *storage.MemStore }

func (cooldownErrStore) CooldownRecord(string) error { return errors.New("disk full") }

func TestProcessJob_DeliveredRetryIsDoneWithoutCooldown(t *testing.T) {
	store := cooldownErrStore{storage.NewMemStore(100, time.Minute)}
	cs := &countingSink{}

	newOutcomePool(store, cs).processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{IP: "203.0.113.42", Attempts: 1}))

	assert.Equal(t, 1, cs.count())
	assert.Zero(t, retryCount(t, store))
}

func TestProcessJob_RetryQuota(t *testing.T) {
	today := storage.QuotaDate(time.Now())
	tests := []struct {
		name      string
		chargedOn string
		outcome   error
		count     int // quota units used today
	}{
		{"charged today", today, nil, 0},
		{"charged yesterday", yesterday(), nil, 1},
		{"charge date unknown", "", nil, 1},
		{"charged yesterday, whitelisted by AbuseIPDB", yesterday(), sink.ErrWhitelisted, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := storage.NewMemStore(100, time.Minute)
			p := newOutcomePool(store, &errSink{err: tt.outcome})
			p.processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{
				IP: "203.0.113.42", Attempts: 1, ChargedOn: tt.chargedOn,
			}))
			assert.Equal(t, tt.count, store.QuotaCount())
			assert.Zero(t, retryCount(t, store))
		})
	}
}

func TestProcessJob_RetryIsChargedOncePerDay(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	p := newOutcomePool(store, &errSink{err: errors.New("503")})

	p.processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{
		IP: "203.0.113.42", Type: "ban", Attempts: 1, ChargedOn: yesterday(), DecisionKeys: []string{"uuid:7b1c"},
	}))
	recs := dueRetries(t, store)
	require.Len(t, recs, 1)
	assert.Equal(t, storage.RetryRecord{
		BucketKey: "203.0.113.42", IP: "203.0.113.42", Type: "ban", Attempts: 2,
		ChargedOn: storage.QuotaDate(time.Now()), DecisionKeys: []string{"uuid:7b1c"},
	}, recs[0])

	p.processJob(context.Background(), dueRetryJob(t, store, recs[0]))
	assert.Equal(t, 1, store.QuotaCount())
}

func TestProcessJob_RetryWaitsForQuota(t *testing.T) {
	store := storage.NewMemStore(0, time.Minute)
	cs := &countingSink{}
	p := newOutcomePool(store, cs)

	p.processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{
		IP: "203.0.113.42", Attempts: 1, ChargedOn: yesterday(),
	}))

	assert.Zero(t, cs.count())
	midnight := nextQuotaDay(time.Now())
	assert.False(t, store.RetryDue("203.0.113.42", midnight.Add(-time.Second)))
	assert.True(t, store.RetryDue("203.0.113.42", midnight))
	assert.Equal(t, 1, dueRetries(t, store)[0].Attempts, "waiting is not an attempt")
}

func TestNextQuotaDay(t *testing.T) {
	zone := time.FixedZone("UTC-5", -5*60*60)
	at := time.Date(2026, 2, 17, 20, 30, 0, 0, zone) // 01:30 UTC on the 18th
	assert.Equal(t, time.Date(2026, 2, 19, 0, 0, 0, 0, time.UTC), nextQuotaDay(at))
}

type quotaErrStore struct{ *storage.MemStore }

func (quotaErrStore) QuotaConsume() (bool, error) { return false, errors.New("disk full") }

func TestProcessJob_StoreFailureKeepsRetryQueued(t *testing.T) {
	newStore := func() *storage.MemStore { return storage.NewMemStore(0, time.Minute) }
	rec := storage.RetryRecord{IP: "203.0.113.42", Attempts: 1}

	t.Run("quota not charged", func(t *testing.T) {
		store := quotaErrStore{newStore()}
		cs := &countingSink{}
		newOutcomePool(store, cs).processJob(context.Background(), dueRetryJob(t, store, rec))
		assert.Zero(t, cs.count())
		assert.Equal(t, 1, retryCount(t, store))
	})

	t.Run("not postponed", func(t *testing.T) {
		base := newStore()
		job := dueRetryJob(t, base, rec)
		cs := &countingSink{}
		newOutcomePool(&retryEnqueueErrStore{MemStore: base}, cs).processJob(context.Background(), job)
		assert.Zero(t, cs.count())
		assert.Equal(t, 1, retryCount(t, base))
	})

	t.Run("not rescheduled", func(t *testing.T) {
		store := &unwritableStore{MemStore: newStore()}
		charged := rec
		charged.ChargedOn = storage.QuotaDate(time.Now())
		job := dueRetryJob(t, store, charged)
		lost := skipped("retry_enqueue_failed")
		sent := &hookSink{err: errors.New("503"), hook: func() { store.fail(true) }}
		newOutcomePool(store, sent).processJob(context.Background(), job)
		assert.Equal(t, 1, sent.count())
		assert.Equal(t, lost, skipped("retry_enqueue_failed"), "the entry is still queued")
		assert.False(t, store.RetryDue("203.0.113.42", time.Now().Add(retryLease-time.Minute)))
		assert.True(t, store.RetryDue("203.0.113.42", time.Now().Add(retryLease)))
		assert.Equal(t, 2, dueRetries(t, store)[0].Attempts, "the attempt is counted")
	})
}

// unwritableStore refuses every write while fail is set, as state.db does on
// a full or read-only volume. Reads keep working.
type unwritableStore struct {
	*storage.MemStore
	failing atomic.Bool
}

var errUnwritable = errors.New("no space left on device")

func (s *unwritableStore) fail(v bool) { s.failing.Store(v) }

func (s *unwritableStore) Admit(ip string) (storage.Admission, error) {
	if s.failing.Load() {
		return 0, errUnwritable
	}
	return s.MemStore.Admit(ip)
}

func (s *unwritableStore) QuotaConsume() (bool, error) {
	if s.failing.Load() {
		return false, errUnwritable
	}
	return s.MemStore.QuotaConsume()
}

func (s *unwritableStore) RetryEnqueue(rec storage.RetryRecord, retryAfter time.Time) error {
	if s.failing.Load() {
		return errUnwritable
	}
	return s.MemStore.RetryEnqueue(rec, retryAfter)
}

func (s *unwritableStore) RetryDelete(ip string) error {
	if s.failing.Load() {
		return errUnwritable
	}
	return s.MemStore.RetryDelete(ip)
}

func (s *unwritableStore) RetryDrop(ip string) error {
	if s.failing.Load() {
		return errUnwritable
	}
	return s.MemStore.RetryDrop(ip)
}

// hookSink calls hook during every report and then returns err.
type hookSink struct {
	countingSink
	hook func()
	err  error
}

func (s *hookSink) Report(ctx context.Context, r *sink.Report) error {
	s.hook()
	_ = s.countingSink.Report(ctx, r)
	return s.err
}

func TestFlushRetryQueue_NothingIsSentWhileStoreIsUnwritable(t *testing.T) {
	for name, chargedOn := range map[string]string{
		"charged today":     storage.QuotaDate(time.Now()),
		"charged yesterday": yesterday(),
	} {
		t.Run(name, func(t *testing.T) {
			store := &unwritableStore{MemStore: storage.NewMemStore(100, time.Minute)}
			rec := storage.RetryRecord{IP: "203.0.113.42", Attempts: 1, ChargedOn: chargedOn}
			require.NoError(t, store.RetryEnqueue(rec, time.Now().Add(-time.Second)))
			cs := &countingSink{}
			check := func() {
				b := buildTestBouncer(store, []sink.Sink{cs})
				b.flushRetryQueue()
				b.pool.stop()
			}

			store.fail(true)
			check()
			check()
			assert.Zero(t, cs.count())
			assert.Equal(t, 1, dueRetries(t, store)[0].Attempts)

			store.fail(false)
			check()
			check()
			assert.Equal(t, 1, cs.count())
		})
	}
}

func TestHandleStreamBatch_NothingIsSentWhileStoreIsUnwritable(t *testing.T) {
	store := &unwritableStore{MemStore: storage.NewMemStore(100, time.Minute)}
	store.fail(true)
	cs := &countingSink{}

	b := newBatchBouncer(store, cs, 1, 16)
	b.handleStreamBatch(streamBatch(batchDecision{1, "203.0.113.42", "crowdsec", "crowdsecurity/ssh-bf", "4h"}))
	b.pool.stop()

	assert.Zero(t, cs.count())
	assert.False(t, store.DecisionHandled("id:1:203.0.113.42"), "a restart gives it another chance")
}

func TestProcessJob_RetryAttemptIsRecordedBeforeSending(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	job := dueRetryJob(t, store, storage.RetryRecord{IP: "203.0.113.42", Attempts: 1, ChargedOn: yesterday()})
	hs := &hookSink{hook: func() {
		assert.False(t, store.RetryDue("203.0.113.42", time.Now()))
		recs := dueRetries(t, store)
		if assert.Len(t, recs, 1, "a crash now does not lose the report") {
			assert.Equal(t, 2, recs[0].Attempts)
			assert.Equal(t, storage.QuotaDate(time.Now()), recs[0].ChargedOn)
		}
	}}

	newOutcomePool(store, hs).processJob(context.Background(), job)

	assert.Equal(t, 1, hs.count())
	assert.Zero(t, retryCount(t, store))
}

func TestProcessJob_UnrecordedRetryAttemptReturnsQuotaUnit(t *testing.T) {
	base := storage.NewMemStore(100, time.Minute)
	job := dueRetryJob(t, base, storage.RetryRecord{IP: "203.0.113.42", Attempts: 1, ChargedOn: yesterday()})
	cs := &countingSink{}

	newOutcomePool(&retryEnqueueErrStore{MemStore: base}, cs).processJob(context.Background(), job)

	assert.Zero(t, cs.count())
	assert.Zero(t, base.QuotaCount())
}

// The process can end between the last attempt and the write of its outcome.
func TestProcessJob_RetryWithoutAttemptsLeftIsNotSent(t *testing.T) {
	store := storage.NewMemStore(100, time.Minute)
	cs := &countingSink{}
	before := skipped("retry_exhausted")

	newOutcomePool(store, cs).processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{
		IP: "203.0.113.42", Attempts: maxDeliveryAttempts, ChargedOn: storage.QuotaDate(time.Now()),
	}))

	assert.Zero(t, cs.count())
	assert.Zero(t, retryCount(t, store))
	assert.Equal(t, before+1, skipped("retry_exhausted"))
}

func TestProcessJob_RetryExhausted_DropFailureKeepsEntry(t *testing.T) {
	store := retryDropErrStore{storage.NewMemStore(100, time.Minute)}
	p := newOutcomePool(store, &errSink{err: errors.New("503")})
	before := skipped("retry_exhausted")

	p.processJob(context.Background(), dueRetryJob(t, store, storage.RetryRecord{IP: "203.0.113.42", Attempts: maxDeliveryAttempts - 1}))

	assert.Equal(t, before, skipped("retry_exhausted"), "counted once it is dropped")
	assert.Equal(t, maxDeliveryAttempts, dueRetries(t, store)[0].Attempts)
}

// seedStore opens the state.db of cfg, passes it to seed and closes it again.
func seedStore(t *testing.T, cfg *config.Config, seed func(*storage.BoltStore)) {
	t.Helper()
	store, err := storage.Open(filepath.Join(cfg.DataDir, "state.db"), cfg.DailyLimit, cfg.CooldownDuration)
	require.NoError(t, err)
	seed(store)
	require.NoError(t, store.Close())
}

func TestRun_QueuedRetryRespectsWhitelistAfterRestart(t *testing.T) {
	cfg := baseRunConfig(t, newRestartLAPI(t, func() string { return "" }))
	seedStore(t, cfg, func(s *storage.BoltStore) {
		for _, ip := range []string{"203.0.113.42", "203.0.113.43"} {
			require.NoError(t, s.RetryEnqueue(storage.RetryRecord{IP: ip, Attempts: 1}, time.Now().Add(-time.Second)))
		}
	})
	cfg.Whitelist = []netip.Prefix{netip.MustParsePrefix("203.0.113.42/32")}

	assert.Equal(t, 1, runBouncer(t, cfg, 250*time.Millisecond))
}

// The bouncer was stopped for weeks. The queued report is too old to send, but
// the decision itself is still active, so it is reported as a new one.
func TestRun_OverdueRetryIsDroppedAtStartup(t *testing.T) {
	key := (&decision.Decision{ID: 7, Value: "203.0.113.42"}).Key()
	for name, tt := range map[string]struct {
		active  string
		reports int
	}{
		"decision ended":        {"", 0},
		"decision still active": {activeDecision(7, ""), 1},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := expiredCooldownConfig(t, newRestartLAPI(t, func() string { return tt.active }))
			seedStore(t, cfg, func(s *storage.BoltStore) {
				rec := storage.RetryRecord{IP: "203.0.113.42", Attempts: 1, DecisionKeys: []string{key}}
				require.NoError(t, s.RetryEnqueue(rec, time.Now().Add(-40*24*time.Hour)))
				require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{key: time.Now().Add(time.Hour)}))
			})
			assert.Equal(t, tt.reports, runBouncer(t, cfg, 250*time.Millisecond))
		})
	}
}

func TestRun_StartupPruneErrorIsTolerated(t *testing.T) {
	b, err := New(baseRunConfig(t, newRestartLAPI(t, func() string { return "" })), []sink.Sink{&recordingSink{}})
	require.NoError(t, err)
	require.NoError(t, b.store.Close())
	b.store = &janitorErrorStore{}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	assert.NoError(t, b.Run(ctx))
}

// Five retries were charged to yesterday's quota. With a limit of one, today's
// single unit covers either a retry or the new decision, never more.
func TestRun_RetriesAfterMidnightStayWithinDailyLimit(t *testing.T) {
	cfg := baseRunConfig(t, newRestartLAPI(t, func() string { return activeDecision(7, "") }))
	cfg.DailyLimit = 1
	seedStore(t, cfg, func(s *storage.BoltStore) {
		for i := 0; i < 5; i++ {
			rec := storage.RetryRecord{IP: fmt.Sprintf("198.51.100.%d", i), Attempts: 1, ChargedOn: yesterday()}
			require.NoError(t, s.RetryEnqueue(rec, time.Now().Add(-time.Second)))
		}
	})
	db, err := bolt.Open(filepath.Join(cfg.DataDir, "state.db"), 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		quota := fmt.Sprintf(`{"count":1,"date":%q}`, yesterday())
		return tx.Bucket([]byte("quota")).Put([]byte("today"), []byte(quota))
	}))
	require.NoError(t, db.Close())

	assert.Equal(t, 1, runBouncer(t, cfg, 300*time.Millisecond))
	seedStore(t, cfg, func(s *storage.BoltStore) {
		assert.Equal(t, 1, s.QuotaCount())
		assert.GreaterOrEqual(t, retryCount(t, s), 4, "the other retries wait for the next day")
	})
}
