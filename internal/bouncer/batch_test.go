package bouncer

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/config"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
)

// batchDecision is one decision of a stream batch.
type batchDecision struct {
	id       int64
	ip       string
	origin   string
	scenario string
	duration string
}

func streamBatch(decisions ...batchDecision) *models.DecisionsStreamResponse {
	batch := &models.DecisionsStreamResponse{}
	for _, d := range decisions {
		m := streamDecision(d.ip, d.origin, d.scenario)
		m.ID = d.id
		m.Duration = &d.duration
		batch.New = append(batch.New, m)
	}
	return batch
}

// repeatedAddresses returns two decisions for each of n addresses, ordered
// A1 A2 B1 B2 when adjacent and A1 B1 A2 B2 otherwise.
func repeatedAddresses(n int, adjacent bool) []batchDecision {
	first := make([]batchDecision, n)
	second := make([]batchDecision, n)
	for i := range n {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		first[i] = batchDecision{int64(2*i + 1), ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"}
		second[i] = batchDecision{int64(2*i + 2), ip, "crowdsec", "crowdsecurity/ssh-slow-bf", "4h"}
	}
	if !adjacent {
		return append(first, second...)
	}
	var all []batchDecision
	for i := range n {
		all = append(all, first[i], second[i])
	}
	return all
}

var batchOrders = map[string]bool{"A1 A2 B1 B2": true, "A1 B1 A2 B2": false}

func newBatchBouncer(store storage.Store, s sink.Sink, workers, buffer int) *Bouncer {
	return &Bouncer{
		cfg:        &config.Config{},
		preFilters: buildPreQueueFilters(&config.Config{}),
		store:      store,
		pool:       newWorkerPool(context.Background(), workers, buffer, store, []sink.Sink{s}, nil, nil),
	}
}

// The workers are held up until the whole batch is submitted, so the buffer
// must hold every address. The cooldown never holds a decision back.
func TestHandleStreamBatch_RepeatedAddressTakesOneBufferSlot(t *testing.T) {
	const addresses, workers = 50, 4
	for name, adjacent := range batchOrders {
		t.Run(name, func(t *testing.T) {
			store := storage.NewMemStore(1000, 0)
			decisions := repeatedAddresses(addresses, adjacent)
			bs := &blockingSink{started: make(chan struct{}, len(decisions)), release: make(chan struct{})}
			dropped := skipped("buffer_full")

			b := newBatchBouncer(store, bs, workers, addresses)
			b.handleStreamBatch(streamBatch(decisions...))
			close(bs.release)
			b.pool.stop()

			assert.Equal(t, addresses, bs.count(), "one report per address")
			assert.Equal(t, dropped, skipped("buffer_full"))

			b = newBatchBouncer(store, bs, workers, addresses)
			b.handleStreamBatch(streamBatch(decisions...))
			b.pool.stop()
			assert.Equal(t, addresses, bs.count(), "the same decisions after a restart are not reported again")
		})
	}
}

func TestRun_RestartDoesNotRepeatReportsForRepeatedAddresses(t *testing.T) {
	for name, adjacent := range batchOrders {
		t.Run(name, func(t *testing.T) {
			active := ""
			for i, d := range repeatedAddresses(5, adjacent) {
				if i > 0 {
					active += ","
				}
				active += streamJSON(int(d.id), d.origin, d.ip, d.duration)
			}
			cfg := expiredCooldownConfig(t, newRestartLAPI(t, func() string { return active }))
			assert.Equal(t, 5, runBouncer(t, cfg, 250*time.Millisecond))
			assert.Equal(t, 0, runBouncer(t, cfg, 250*time.Millisecond))
		})
	}
}

func TestHandleStreamBatch_ScenarioForRepeatedAddress(t *testing.T) {
	const ip = "203.0.113.42"
	tests := []struct {
		name      string
		decisions []batchDecision
		want      string
	}{
		{"the decision that ends last", []batchDecision{
			{1, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"},
			{2, ip, "crowdsec", "crowdsecurity/http-probing", "24h"},
			{3, ip, "crowdsec", "crowdsecurity/ssh-slow-bf", "1h"},
		}, "crowdsecurity/http-probing"},
		{"the first of equal length", []batchDecision{
			{1, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"},
			{2, ip, "crowdsec", "crowdsecurity/http-probing", "4h"},
		}, "crowdsecurity/ssh-bf"},
		{"a detection before a longer manual decision", []batchDecision{
			{1, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"},
			{2, ip, "cscli", "kept out for good", "8760h"},
		}, "crowdsecurity/ssh-bf"},
		{"a detection after a longer manual decision", []batchDecision{
			{1, ip, "cscli", "kept out for good", "8760h"},
			{2, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"},
		}, "crowdsecurity/ssh-bf"},
		{"an IPv4-mapped form of the address", []batchDecision{
			{1, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"},
			{2, "::ffff:" + ip, "crowdsec", "crowdsecurity/http-probing", "24h"},
		}, "crowdsecurity/http-probing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &fakeSink{}
			b := newBatchBouncer(storage.NewMemStore(1000, time.Hour), fs, 1, 16)
			b.handleStreamBatch(streamBatch(tt.decisions...))
			b.pool.stop()

			require.Len(t, fs.reports, 1)
			assert.Equal(t, tt.want, fs.reports[0].Scenario)
		})
	}
}

// Every decision of a batch is counted once and remembered as handled unless
// it was dropped without a report.
func TestHandleStreamBatch_OutcomeCoversEveryDecisionForTheAddress(t *testing.T) {
	const ip = "203.0.113.42"
	decisions := []batchDecision{
		{1, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"},
		{2, ip, "crowdsec", "crowdsecurity/ssh-slow-bf", "4h"},
		{3, ip, "cscli", "manual ban", "4h"},
	}
	inCooldown := storage.NewMemStore(1000, time.Hour)
	require.NoError(t, inCooldown.CooldownRecord(ip))

	tests := []struct {
		name    string
		store   storage.Store
		err     error
		filter  string
		count   float64
		handled bool
	}{
		{"reported", storage.NewMemStore(1000, time.Hour), nil, "cooldown", 2, true},
		{"queued for retry", storage.NewMemStore(1000, time.Hour), errors.New("503"), "cooldown", 2, true},
		{"cooldown active", inCooldown, nil, "cooldown", 3, true},
		{"quota exhausted", storage.NewMemStore(0, time.Hour), nil, "quota", 3, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := skipped(tt.filter)
			b := newBatchBouncer(tt.store, &errSink{err: tt.err}, 1, 16)
			b.handleStreamBatch(streamBatch(decisions...))
			b.pool.stop()

			assert.Equal(t, before+tt.count, skipped(tt.filter))
			for _, d := range decisions {
				key := (&decision.Decision{ID: d.id, Value: ip}).Key()
				assert.Equal(t, tt.handled, tt.store.DecisionHandled(key), key)
			}
		})
	}

	t.Run("buffer full", func(t *testing.T) {
		before := skipped("buffer_full")
		store := storage.NewMemStore(1000, time.Hour)
		b := newBatchBouncer(store, &errSink{}, 0, 0)
		b.handleStreamBatch(streamBatch(decisions...))
		assert.Equal(t, before+3, skipped("buffer_full"))
		assert.False(t, store.DecisionHandled("id:1:"+ip))
	})
}

// A report sent at once is dated by AbuseIPDB. One that was queued carries the
// time its decision was first received, however often it is queued again.
func TestReport_ReceiptTimeOnlyFromRetryQueue(t *testing.T) {
	const ip = "203.0.113.42"
	store := storage.NewMemStore(1000, time.Hour)
	start := time.Now().Truncate(time.Second)

	fs := &failingFakeSink{}
	b := newBatchBouncer(store, fs, 1, 16)
	b.handleStreamBatch(streamBatch(batchDecision{1, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"}))
	b.pool.stop()
	require.Len(t, fs.reports, 1)
	assert.True(t, fs.reports[0].ReceivedAt.IsZero())

	receivedAt := dueRetries(t, store)[0].ReceivedAt
	assert.WithinRange(t, receivedAt, start, time.Now())

	// The entry was queued two hours ago.
	rec := dueRetries(t, store)[0]
	rec.ReceivedAt = receivedAt.Add(-2 * time.Hour)
	for range 2 {
		require.NoError(t, store.RetryEnqueue(rec, time.Now().Add(-time.Second)))
		b = newBatchBouncer(store, fs, 1, 16)
		b.flushRetryQueue()
		b.pool.stop()
		assert.True(t, fs.reports[len(fs.reports)-1].ReceivedAt.Equal(receivedAt.Add(-2*time.Hour)))
		rec = dueRetries(t, store)[0]
	}
	assert.Len(t, fs.reports, 3)
}

// failingFakeSink records every report and refuses it.
type failingFakeSink struct{ fakeSink }

func (s *failingFakeSink) Report(_ context.Context, r *sink.Report) error {
	s.reports = append(s.reports, r)
	return errors.New("503")
}

// Giving up on a queued report gives all the decisions it covers another
// chance after a restart.
func TestProcessJob_RetryQueueCoversEveryDecisionForTheAddress(t *testing.T) {
	const ip = "203.0.113.42"
	store := storage.NewMemStore(1000, time.Hour)
	b := newBatchBouncer(store, &errSink{err: errors.New("503")}, 1, 16)
	b.handleStreamBatch(streamBatch(
		batchDecision{1, ip, "crowdsec", "crowdsecurity/ssh-bf", "4h"},
		batchDecision{2, ip, "crowdsec", "crowdsecurity/ssh-slow-bf", "4h"},
	))
	b.pool.stop()

	recs := dueRetries(t, store)
	require.Len(t, recs, 1)
	assert.Equal(t, []string{"id:1:" + ip, "id:2:" + ip}, recs[0].DecisionKeys)

	require.NoError(t, store.RetryDrop(ip))
	assert.False(t, store.DecisionHandled("id:1:"+ip))
	assert.False(t, store.DecisionHandled("id:2:"+ip))
}
