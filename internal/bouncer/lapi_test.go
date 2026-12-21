package bouncer

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/config"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
)

// streamLAPI answers the first stream request with every decision when the
// request has dedup=false, and with the longest per address otherwise.
type streamLAPI struct {
	longest string // decisions of a default response
	all     string // decisions of a dedup=false response

	mu       sync.Mutex
	streamed bool
	queries  map[string][]string // request path -> raw queries
}

func (l *streamLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.queries == nil {
		l.queries = make(map[string][]string)
	}
	l.queries[r.URL.Path] = append(l.queries[r.URL.Path], r.URL.RawQuery)

	w.Header().Set("Content-Type", "application/json")
	if !strings.HasSuffix(r.URL.Path, decisionStreamPath) {
		fmt.Fprint(w, `{}`)
		return
	}
	decisions := ""
	if !l.streamed {
		l.streamed = true
		decisions = l.longest
		if r.URL.Query().Get("dedup") == "false" {
			decisions = l.all
		}
	}
	fmt.Fprintf(w, `{"deleted":null,"new":[%s]}`, decisions)
}

func (l *streamLAPI) queriesFor(path string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.queries[path]...)
}

func streamJSON(id int, origin, ip, duration string) string {
	return fmt.Sprintf(`{"id":%d,"duration":%q,"origin":%q,"scenario":"crowdsecurity/ssh-bf","scope":"Ip","type":"ban","value":%q}`,
		id, duration, origin, ip)
}

// waitLimit bounds how long a test waits for something that must happen. It
// only matters when the test fails, so it is generous.
const waitLimit = 30 * time.Second

// runBouncer runs a bouncer on cfg until the decisions of its first LAPI pull
// are handled and every condition in until holds, and returns the number of
// reports.
func runBouncer(t *testing.T, cfg *config.Config, until ...func() bool) int {
	t.Helper()
	rs := &recordingSink{}
	b, err := New(cfg, []sink.Sink{rs})
	require.NoError(t, err)
	defer b.Close()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- b.Run(ctx) }()

	// Batches are read one at a time, so a second pull means that the first
	// batch has been submitted. Run lets the workers finish it before it returns.
	var first int64
	pulled := func() bool { first = b.health.lastLAPIPull.Load(); return first != 0 }
	pulledAgain := func() bool { return b.health.lastLAPIPull.Load() != first }
	for _, condition := range append([]func() bool{pulled, pulledAgain}, until...) {
		assert.Eventually(t, condition, waitLimit, 5*time.Millisecond)
	}
	cancel()
	require.NoError(t, <-errCh)
	return rs.Count()
}

func TestRun_ReportsLocalDecisionForBlocklistedIP(t *testing.T) {
	capi := streamJSON(1, "CAPI", "203.0.113.42", "150h0m0s")
	local := streamJSON(2, "crowdsec", "203.0.113.42", "4h0m0s")
	lapi := &streamLAPI{longest: capi, all: capi + "," + local}
	srv := httptest.NewServer(lapi)
	defer srv.Close()

	assert.Equal(t, 1, runBouncer(t, baseRunConfig(t, srv.URL)))
}

func TestRun_SeveralDecisionsForOneIP_OneReportPerCooldown(t *testing.T) {
	all := strings.Join([]string{
		streamJSON(1, "crowdsec", "203.0.113.42", "4h0m0s"),
		streamJSON(2, "crowdsec", "203.0.113.42", "3h0m0s"),
		streamJSON(3, "cscli", "203.0.113.42", "24h0m0s"),
	}, ",")
	srv := httptest.NewServer(&streamLAPI{all: all})
	defer srv.Close()

	cfg := baseRunConfig(t, srv.URL)
	cfg.CooldownDuration = time.Minute
	cfg.WorkerCount = 4
	assert.Equal(t, 1, runBouncer(t, cfg))
}

func TestRun_LAPIWithoutDedupParameter(t *testing.T) {
	longest := streamJSON(1, "CAPI", "203.0.113.42", "150h0m0s") + "," +
		streamJSON(3, "crowdsec", "203.0.113.43", "4h0m0s")
	srv := httptest.NewServer(&streamLAPI{longest: longest, all: longest})
	defer srv.Close()

	assert.Equal(t, 1, runBouncer(t, baseRunConfig(t, srv.URL)))
}

func TestRun_DedupParameterOnlyOnTheStream(t *testing.T) {
	lapi := &streamLAPI{all: streamJSON(1, "crowdsec", "203.0.113.42", "4h0m0s")}
	srv := httptest.NewServer(lapi)
	defer srv.Close()

	cfg := baseRunConfig(t, srv.URL+"/crowdsec/")
	cfg.UsageMetricsEnabled = true
	cfg.UsageMetricsInterval = 50 * time.Millisecond
	const usagePath = "/crowdsec/v1/usage-metrics"
	runBouncer(t, cfg, func() bool { return len(lapi.queriesFor(usagePath)) > 0 })

	stream := lapi.queriesFor("/crowdsec/v1/decisions/stream")
	require.NotEmpty(t, stream)
	assert.Contains(t, stream[0], "startup=true", "existing parameters are kept")
	for _, q := range stream {
		assert.Contains(t, q, "dedup=false")
	}
	for _, q := range lapi.queriesFor(usagePath) {
		assert.Empty(t, q)
	}
}
