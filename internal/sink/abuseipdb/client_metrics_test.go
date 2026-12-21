package abuseipdb

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/metrics"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
)

func init() {
	// Isolate metrics from the default registry and from bouncer_test.go's registry.
	metrics.RegisterWith(prometheus.NewRegistry())
}

// TestReport_ContextDeadline_IncrementsTimeoutMetric proves that a hung API call
// is cancelled by the per-request context and increments the "timeout" error metric.
func TestReport_ContextDeadline_IncrementsTimeoutMetric(t *testing.T) {
	before := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("timeout"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond) // outlast the 200 ms context below
	}))
	defer func() {
		srv.CloseClientConnections()
		srv.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(ctx, &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})

	require.Error(t, err)
	after := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("timeout"))
	assert.Equal(t, float64(1), after-before,
		"api_errors{type=timeout} must be incremented by exactly 1")
}

// TestReport_SlowResponse_CountsAsTimeout checks that a request that outlasts
// reportTimeout counts as "timeout" rather than "network", and is retried.
func TestReport_SlowResponse_CountsAsTimeout(t *testing.T) {
	orig := reportTimeout
	reportTimeout = 20 * time.Millisecond
	t.Cleanup(func() { reportTimeout = orig })
	timeouts := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("timeout"))
	network := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("network"))

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)

	c := buildFastClient(srv.URL, srv.URL)
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, float64(3), testutil.ToFloat64(metrics.APIErrors.WithLabelValues("timeout"))-timeouts)
	assert.Equal(t, network, testutil.ToFloat64(metrics.APIErrors.WithLabelValues("network")))
}

// TestReport_Shutdown_CountsNoAPIError checks that a request cut off by a
// cancelled context is not blamed on AbuseIPDB.
func TestReport_Shutdown_CountsNoAPIError(t *testing.T) {
	timeouts := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("timeout"))
	network := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("network"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := buildFastClient("http://127.0.0.1:1", "http://127.0.0.1:1")
	err := c.Report(ctx, &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})

	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, timeouts, testutil.ToFloat64(metrics.APIErrors.WithLabelValues("timeout")))
	assert.Equal(t, network, testutil.ToFloat64(metrics.APIErrors.WithLabelValues("network")))
}

// TestReport_RateLimit429_IncrementsMetricAndExtractsRetryAfter verifies that a
// 429 response (a) increments the rate_limit metric and (b) extracts the Retry-After
// seconds from the JSON body.
func TestReport_RateLimit429_IncrementsMetricAndExtractsRetryAfter(t *testing.T) {
	before := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("rate_limit"))
	calls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"errors":[{"detail":"Try again in 1 seconds."}]}`)
	}))
	defer srv.Close()

	// Allow up to 3 s so the extracted 1-second Retry-After sleep can complete.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(ctx, &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "rate limited")

	after := testutil.ToFloat64(metrics.APIErrors.WithLabelValues("rate_limit"))
	assert.Equal(t, float64(1), after-before,
		"api_errors{type=rate_limit} must be incremented by exactly 1")
	assert.Equal(t, 1, calls, "429 path must not retry")
}
