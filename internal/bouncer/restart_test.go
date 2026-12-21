package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/config"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
)

// newRestartLAPI returns the URL of an LAPI that sends every active decision,
// as returned by active, on the first poll of a bouncer and nothing after it.
func newRestartLAPI(t *testing.T, active func() string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		decisions := ""
		if r.URL.Query().Get("startup") == "true" {
			decisions = active()
		}
		fmt.Fprintf(w, `{"deleted":null,"new":[%s]}`, decisions)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// expiredCooldownConfig lets every cooldown expire at once, so that only the
// memory of handled decisions can hold a report back.
func expiredCooldownConfig(t *testing.T, lapiURL string) *config.Config {
	cfg := baseRunConfig(t, lapiURL)
	cfg.CooldownDuration = time.Millisecond
	return cfg
}

func activeDecision(id int, uuid string) string {
	return fmt.Sprintf(`{"id":%d,"uuid":%q,"duration":"3h0m0s","origin":"crowdsec","scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":"203.0.113.42"}`, id, uuid)
}

func TestRun_RestartDoesNotRepeatReports(t *testing.T) {
	for name, active := range map[string]string{
		"with uuid":    activeDecision(7, "7b1c4b0e-64a1-4d39-9f2e-0c4c1d1f0a77"),
		"without uuid": activeDecision(7, ""),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := expiredCooldownConfig(t, newRestartLAPI(t, func() string { return active }))
			assert.Equal(t, 1, runBouncer(t, cfg, 250*time.Millisecond))
			assert.Equal(t, 0, runBouncer(t, cfg, 250*time.Millisecond))
		})
	}
}

func TestRun_RestartReportsNewDecisionForSameIP(t *testing.T) {
	active := activeDecision(7, "")
	cfg := expiredCooldownConfig(t, newRestartLAPI(t, func() string { return active }))
	assert.Equal(t, 1, runBouncer(t, cfg, 250*time.Millisecond))

	active += "," + activeDecision(8, "")
	assert.Equal(t, 1, runBouncer(t, cfg, 250*time.Millisecond))
}

func TestRun_RestartDoesNotReportDecisionsHeldBackByCooldown(t *testing.T) {
	cfg := baseRunConfig(t, newRestartLAPI(t, func() string {
		return activeDecision(7, "") + "," + activeDecision(8, "")
	}))
	cfg.CooldownDuration = time.Hour
	assert.Equal(t, 1, runBouncer(t, cfg, 250*time.Millisecond))

	store, err := storage.Open(filepath.Join(cfg.DataDir, "state.db"), 1000, -time.Second)
	require.NoError(t, err)
	require.NoError(t, store.CooldownRecord("203.0.113.42")) // expired
	require.NoError(t, store.Close())
	assert.Equal(t, 0, runBouncer(t, cfg, 250*time.Millisecond))
}

func TestProcessJob_RemembersHandledDecisions(t *testing.T) {
	failedEnqueue := &retryEnqueueErrStore{MemStore: storage.NewMemStore(100, time.Minute)}
	tests := []struct {
		name    string
		store   storage.Store
		err     error
		handled bool
	}{
		{"reported", storage.NewMemStore(100, time.Minute), nil, true},
		{"duplicate", storage.NewMemStore(100, time.Minute), sink.ErrDuplicate, true},
		{"whitelisted by AbuseIPDB", storage.NewMemStore(100, time.Minute), sink.ErrWhitelisted, true},
		{"rejected", storage.NewMemStore(100, time.Minute), sink.ErrPermanent{Err: errors.New("422")}, true},
		{"queued for retry", storage.NewMemStore(100, time.Minute), errors.New("503"), true},
		{"not queued", failedEnqueue, errors.New("503"), false},
		{"quota exhausted", storage.NewMemStore(0, time.Minute), nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &decision.Decision{UUID: "7b1c", Value: "203.0.113.42", EndsAt: time.Now().Add(time.Hour)}
			newOutcomePool(tt.store, &errSink{err: tt.err}).processJob(context.Background(), workerJob{d: d})
			assert.Equal(t, tt.handled, tt.store.DecisionHandled(d.Key()))
		})
	}
}

// markErrStore fails MarkDecisionsHandled and otherwise behaves like MemStore.
type markErrStore struct{ *storage.MemStore }

func (markErrStore) MarkDecisionsHandled(map[string]time.Time) error {
	return errors.New("disk full")
}

func TestProcessJob_MarkFailureKeepsReport(t *testing.T) {
	store := markErrStore{storage.NewMemStore(100, time.Minute)}
	cs := &countingSink{}
	d := &decision.Decision{UUID: "7b1c", Value: "203.0.113.42", EndsAt: time.Now().Add(time.Hour)}

	p := newOutcomePool(store, cs)
	p.processJob(context.Background(), workerJob{d: d})

	assert.Equal(t, 1, cs.count())
	assert.False(t, store.DecisionHandled(d.Key()))

	p.processJob(context.Background(), workerJob{d: d})
	assert.Equal(t, 1, cs.count(), "the cooldown written before the report holds it back")
}
