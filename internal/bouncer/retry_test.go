package bouncer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/config"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
)

// buildTestBouncer creates a minimal Bouncer for retry worker tests.
func buildTestBouncer(store storage.Store, sinks []sink.Sink) *Bouncer {
	cfg := &config.Config{
		RetryCheckInterval: 30 * time.Second,
	}
	b := &Bouncer{
		cfg:   cfg,
		store: store,
		sinks: sinks,
	}
	// pool must be initialised because flushRetryQueue calls b.pool.submit.
	ctx, cancel := context.WithCancel(context.Background())
	_ = cancel
	b.pool = newWorkerPool(ctx, 1, 64, store, sinks, nil, nil)
	return b
}

func TestFlushRetryQueue_DrainsPastDue(t *testing.T) {
	store := storage.NewMemStore(1000, time.Minute)
	cs := &countingSink{}
	b := buildTestBouncer(store, []sink.Sink{cs})

	// Enqueue a past-due retry entry.
	past := time.Now().Add(-time.Second)
	if err := store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", Attempts: 1}, past); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}

	b.flushRetryQueue()
	b.pool.stop()

	if got := cs.count(); got != 1 {
		t.Errorf("expected 1 report for past-due retry entry, got %d", got)
	}

	// Entry must have been removed from the store.
	count, err := store.RetryCount()
	if err != nil {
		t.Fatalf("RetryCount: %v", err)
	}
	if count != 0 {
		t.Errorf("expected retry queue empty after flush, got %d", count)
	}
}

func TestFlushRetryQueue_IgnoresFuture(t *testing.T) {
	store := storage.NewMemStore(1000, time.Minute)
	cs := &countingSink{}
	b := buildTestBouncer(store, []sink.Sink{cs})

	// Enqueue a future entry — should not be flushed.
	future := time.Now().Add(time.Hour)
	if err := store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", Attempts: 1}, future); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}

	b.flushRetryQueue()
	b.pool.stop()

	if got := cs.count(); got != 0 {
		t.Errorf("expected 0 reports for future retry entry, got %d", got)
	}
}

// dequeueErrStore returns an error from RetryDequeue so we can exercise the
// error branch in flushRetryQueue.
type dequeueErrStore struct{ *storage.MemStore }

func (s *dequeueErrStore) RetryDequeue(time.Time, int) ([]storage.RetryRecord, error) {
	return nil, errors.New("dequeue failed")
}

// retryCountErrStore returns an error from RetryCount.
type retryCountErrStore struct{ *storage.MemStore }

func (s *retryCountErrStore) RetryCount() (int, error) {
	return 0, errors.New("count failed")
}

// retryDeleteErrStore returns an error from RetryDelete.
type retryDeleteErrStore struct{ *storage.MemStore }

func (s *retryDeleteErrStore) RetryDelete(string) error {
	return errors.New("delete failed")
}

func TestFlushRetryQueue_DequeueError(t *testing.T) {
	base := storage.NewMemStore(1000, time.Minute)

	// Seed a past-due entry so RetryCount > 0 and the dequeue path is reached.
	past := time.Now().Add(-time.Second)
	if err := base.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", Attempts: 1}, past); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}

	store := &dequeueErrStore{MemStore: base}
	cs := &countingSink{}
	b := buildTestBouncer(store, []sink.Sink{cs})

	// Must not panic even when dequeue returns an error.
	b.flushRetryQueue()
	b.pool.stop()

	if got := cs.count(); got != 0 {
		t.Errorf("expected 0 reports when dequeue fails, got %d", got)
	}
}

func TestRunRetryWorker_TickerFires(t *testing.T) {
	store := storage.NewMemStore(1000, time.Minute)
	cs := &countingSink{}

	cfg := &config.Config{RetryCheckInterval: 20 * time.Millisecond}
	b := &Bouncer{cfg: cfg, store: store, sinks: []sink.Sink{cs}}

	ctx, cancel := context.WithCancel(context.Background())
	b.pool = newWorkerPool(ctx, 1, 64, store, []sink.Sink{cs}, nil, nil)

	// Enqueue a past-due entry so a tick actually does something observable.
	past := time.Now().Add(-time.Second)
	if err := store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", Attempts: 1}, past); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}

	workerDone := make(chan struct{})
	go func() {
		b.runRetryWorker(ctx)
		close(workerDone)
	}()

	// The first entry can be sent by the flush at startup, the second only by
	// the ticker.
	assert.Eventually(t, func() bool { return cs.count() == 1 }, waitLimit, 5*time.Millisecond)
	if err := store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.43", Attempts: 1}, past); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}
	assert.Eventually(t, func() bool { return cs.count() == 2 }, waitLimit, 5*time.Millisecond)
	cancel()
	<-workerDone
	b.pool.stop()
}

func TestRunRetryWorker_DrainOnStartup(t *testing.T) {
	store := storage.NewMemStore(1000, time.Minute)
	cs := &countingSink{}

	cfg := &config.Config{RetryCheckInterval: time.Hour} // long interval, relies only on startup drain
	b := &Bouncer{cfg: cfg, store: store, sinks: []sink.Sink{cs}}

	ctx, cancel := context.WithCancel(context.Background())
	b.pool = newWorkerPool(ctx, 1, 64, store, []sink.Sink{cs}, nil, nil)

	past := time.Now().Add(-time.Second)
	if err := store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", Attempts: 1}, past); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}

	workerDone := make(chan struct{})
	go func() {
		b.runRetryWorker(ctx)
		close(workerDone)
	}()

	// The worker flushes the queue before it looks at the context.
	cancel()
	<-workerDone
	b.pool.stop()

	if got := cs.count(); got != 1 {
		t.Errorf("expected 1 report from startup drain, got %d", got)
	}
}

func TestFlushRetryQueue_CountError(t *testing.T) {
	base := storage.NewMemStore(1000, time.Minute)
	store := &retryCountErrStore{MemStore: base}
	cs := &countingSink{}
	b := buildTestBouncer(store, []sink.Sink{cs})

	// Must not panic when RetryCount returns an error.
	b.flushRetryQueue()
	b.pool.stop()

	if got := cs.count(); got != 0 {
		t.Errorf("expected 0 reports when RetryCount fails, got %d", got)
	}
}

func TestFlushRetryQueue_EmptyQueue(t *testing.T) {
	store := storage.NewMemStore(1000, time.Minute)
	cs := &countingSink{}
	b := buildTestBouncer(store, []sink.Sink{cs})

	// Empty store — count == 0 branch must return early without panic.
	b.flushRetryQueue()
	b.pool.stop()

	if got := cs.count(); got != 0 {
		t.Errorf("expected 0 reports for empty retry queue, got %d", got)
	}
}

func TestFlushRetryQueue_DeleteError(t *testing.T) {
	base := storage.NewMemStore(1000, time.Minute)

	past := time.Now().Add(-time.Second)
	if err := base.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", Attempts: 1}, past); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}

	store := &retryDeleteErrStore{MemStore: base}
	cs := &countingSink{}
	b := buildTestBouncer(store, []sink.Sink{cs})

	// The report is sent; only the entry stays behind.
	b.flushRetryQueue()
	b.pool.stop()

	if got := cs.count(); got != 1 {
		t.Errorf("expected 1 report when RetryDelete fails, got %d", got)
	}
}

// TestFlushRetryQueue_ScrubsDefaultReason covers retry entries that still
// hold cscli's default reason, as queued by versions that did not rewrite it.
func TestFlushRetryQueue_ScrubsDefaultReason(t *testing.T) {
	store := storage.NewMemStore(1000, time.Minute)
	fs := &fakeSink{}
	b := buildTestBouncer(store, []sink.Sink{fs})

	past := time.Now().Add(-time.Second)
	if err := store.RetryEnqueue(storage.RetryRecord{IP: "203.0.113.42", Scenario: "manual 'ban' from 'web-01'", Attempts: 1}, past); err != nil {
		t.Fatalf("RetryEnqueue: %v", err)
	}

	b.flushRetryQueue()
	b.pool.stop()

	if len(fs.reports) != 1 {
		t.Fatalf("expected 1 report, got %d", len(fs.reports))
	}
	if got := fs.reports[0].Scenario; got != decision.ManualReason {
		t.Errorf("reported scenario = %q, want %q", got, decision.ManualReason)
	}
}
