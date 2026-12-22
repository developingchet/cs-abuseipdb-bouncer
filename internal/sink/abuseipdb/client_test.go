package abuseipdb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
)

// buildClient creates a Client wired to the given test server URLs.
func buildClient(reportURL, checkURL string) *Client {
	return NewClient(ClientConfig{
		APIKey:    "test-key",
		Precheck:  false,
		ReportURL: reportURL,
		CheckURL:  checkURL,
	})
}

func buildFastClient(reportURL, checkURL string) *Client {
	return NewClient(ClientConfig{
		APIKey:         "test-key",
		Precheck:       false,
		ReportURL:      reportURL,
		CheckURL:       checkURL,
		MaxRetries:     3,
		InitialBackoff: time.Millisecond,
		SleepFn:        func(time.Duration) {},
	})
}

func TestNewClient_Defaults(t *testing.T) {
	c := NewClient(ClientConfig{APIKey: "test-key"})
	assert.Equal(t, defaultReportURL, c.reportURL)
	assert.Equal(t, defaultCheckURL, c.checkURL)
	assert.Equal(t, defaultMaxRetries, c.maxRetries)
	assert.Equal(t, defaultInitialBackoff, c.initialBackoff)
	require.NotNil(t, c.httpClient)
	require.NotNil(t, c.httpClient.Transport)
}

func TestNewClient_UsesProxyFromEnvironment(t *testing.T) {
	c := NewClient(ClientConfig{APIKey: "test-key"})
	transport, ok := c.httpClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.Proxy)
	assert.Equal(t, reflect.ValueOf(http.ProxyFromEnvironment).Pointer(), reflect.ValueOf(transport.Proxy).Pointer())
}

func TestClient_NameAndClose(t *testing.T) {
	c := NewClient(ClientConfig{APIKey: "test-key"})
	assert.Equal(t, "abuseipdb", c.Name())
	require.NoError(t, c.Close())
}

func TestReport_Success(t *testing.T) {
	var received url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "test-key", r.Header.Get("Key"))
		require.Equal(t, "application/json", r.Header.Get("Accept"))
		require.Equal(t, "application/x-www-form-urlencoded", r.Header.Get("Content-Type"))

		require.NoError(t, r.ParseForm())
		received = r.Form

		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{"abuseConfidenceScore":0}}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(context.Background(), &sink.Report{
		IP:         "203.0.113.42",
		DecisionID: 99,
		Scenario:   "crowdsecurity/ssh-bf",
	})

	require.NoError(t, err)
	assert.Equal(t, "203.0.113.42", received.Get("ip"))
	assert.Equal(t, "22,18", received.Get("categories"))
	assert.Equal(t, "CrowdSec detection | scenario: ssh-bf", received.Get("comment"))
}

func TestClient_DoesNotFollowRedirects(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		fmt.Fprint(w, `{"data":{"isWhitelisted":false}}`)
	}))
	defer other.Close()
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL, status)
			}))
			defer srv.Close()
			c := buildFastClient(srv.URL, srv.URL)
			require.Error(t, c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"}))
			_, err := c.checkWhitelisted(context.Background(), "203.0.113.42")
			require.Error(t, err)
			assert.Zero(t, reached.Load(), "a request with the API key reached the redirect target")
		})
	}
}

func TestReport_Validation422_IsPermanent(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnprocessableEntity)
		fmt.Fprint(w, `{"errors":[{"detail":"The ip address must be a valid IPv4 or IPv6 address."}]}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	var perm sink.ErrPermanent
	require.ErrorAs(t, err, &perm)
	assert.Contains(t, err.Error(), "422")
	assert.Contains(t, err.Error(), "valid IPv4")
	assert.Equal(t, 1, calls, "422 must not be retried")
}

func TestReport_Duplicate429_ReturnsErrDuplicate(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Retry-After", "900")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"errors":[{"detail":"You can only report the same IP address (`+"`203.0.113.42`"+`) once in 15 minutes.","status":429,"source":{"parameter":"ip"}}]}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	require.ErrorIs(t, err, sink.ErrDuplicate)
	var rl sink.ErrRateLimit
	assert.False(t, errors.As(err, &rl), "duplicate must not be treated as a rate limit")
	assert.Equal(t, 1, calls)
}

func TestReport_Unauthorized401(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"errors":[{"detail":"Authentication failed."}]}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "401")
	assert.ErrorIs(t, err, sink.ErrUnauthorized)
	// Must not retry on 401
	assert.Equal(t, 1, calls)
}

func TestReport_RateLimit429_UsesRetryAfterHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.Header().Set("X-RateLimit-Reset", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded for this endpoint. See headers for additional details."}]}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	var rl sink.ErrRateLimit
	require.ErrorAs(t, err, &rl)
	assert.Equal(t, time.Hour, rl.RetryAfter)
}

func TestRetryAfter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	hdr := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Set(kv[i], kv[i+1])
		}
		return h
	}
	tests := []struct {
		name string
		h    http.Header
		body string
		want time.Duration
	}{
		{"retry-after header", hdr("Retry-After", "120"), ``, 2 * time.Minute},
		{"reset header when no retry-after", hdr("X-RateLimit-Reset", "1700000300"), ``, 5 * time.Minute},
		{"reset in the past ignored", hdr("X-RateLimit-Reset", "1600000000"), ``, time.Minute},
		{"invalid retry-after falls through to reset", hdr("Retry-After", "soon", "X-RateLimit-Reset", "1700000030"), ``, 30 * time.Second},
		{"body hint", http.Header{}, `{"errors":[{"detail":"Try again in 42 seconds."}]}`, 42 * time.Second},
		{"default", http.Header{}, `{"errors":[{"detail":"Rate limit exceeded"}]}`, time.Minute},
		{"capped", hdr("Retry-After", "999999999"), ``, maxRetryAfter},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, retryAfter(tt.h, []byte(tt.body), now))
		})
	}
}

func TestIsDuplicateReport(t *testing.T) {
	assert.True(t, isDuplicateReport("You can only report the same IP address (`1.2.3.4`) once in 15 minutes."))
	assert.False(t, isDuplicateReport("Daily rate limit of 1000 requests exceeded for this endpoint."))
}

func TestReport_RateLimit429(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded for this user on endpoint '/api/v2/report'. Try again in 1 seconds."}]}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)

	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	require.Error(t, err)

	// Must return ErrRateLimit with correct RetryAfter.
	var rl sink.ErrRateLimit
	assert.True(t, errors.As(err, &rl), "expected ErrRateLimit, got %T: %v", err, err)
	assert.Equal(t, 1*time.Second, rl.RetryAfter)

	// Must make exactly 1 HTTP call (no retry loop, no sleep).
	assert.Equal(t, 1, calls)
}

func TestReport_RateLimit429_ReturnsImmediatelyNoSleep(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"errors":[{"detail":"Try again in 30 seconds."}]}`)
	}))
	defer srv.Close()

	// sleepFn panics if called — 429 must return immediately without sleeping.
	c := NewClient(ClientConfig{
		APIKey:         "test-key",
		ReportURL:      srv.URL,
		CheckURL:       srv.URL,
		MaxRetries:     3,
		InitialBackoff: time.Millisecond,
		SleepFn:        func(time.Duration) { panic("sleepFn must not be called on 429") },
	})

	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	require.Error(t, err)

	var rl sink.ErrRateLimit
	assert.True(t, errors.As(err, &rl))
	assert.Equal(t, 1, calls)
}

func TestReport_NetworkError_ContextCancelledDuringBackoff(t *testing.T) {
	c := NewClient(ClientConfig{
		APIKey:         "test-key",
		ReportURL:      "http://127.0.0.1:1",
		CheckURL:       "http://127.0.0.1:1",
		MaxRetries:     3,
		InitialBackoff: 500 * time.Millisecond,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := c.Report(ctx, &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "deadline exceeded") || strings.Contains(err.Error(), "context canceled"))
}

func TestReport_NetworkError_Retries(t *testing.T) {
	// Point at a URL that will refuse connections.
	c := NewClient(ClientConfig{
		APIKey:         "test-key",
		ReportURL:      "http://127.0.0.1:1",
		CheckURL:       "http://127.0.0.1:1",
		MaxRetries:     3,
		InitialBackoff: time.Millisecond,
		SleepFn:        func(time.Duration) {},
	})
	start := time.Now()
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	elapsed := time.Since(start)

	assert.Error(t, err)
	assert.Contains(t, err.Error(), "attempts")
	assert.Less(t, elapsed, time.Second)
}

func TestReport_UnexpectedStatus_Retries(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"errors":[{"detail":"internal server error"}]}`)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	c := NewClient(ClientConfig{
		APIKey:         "test-key",
		ReportURL:      srv.URL,
		CheckURL:       srv.URL,
		MaxRetries:     3,
		InitialBackoff: 100 * time.Millisecond,
	})
	err := c.Report(ctx, &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	assert.Error(t, err)
	assert.GreaterOrEqual(t, calls, 1)
}

func TestReportWithRetry_ZeroRetriesConfigured(t *testing.T) {
	c := &Client{maxRetries: 0}
	err := c.reportWithRetry(context.Background(), "203.0.113.42", "15", "comment", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "all 0 attempts exhausted")
}

// TestReport_5xx_ExhaustsAllRetries verifies that the client makes exactly
// maxRetries attempts before giving up on persistent 5xx responses.
func TestReport_5xx_ExhaustsAllRetries(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, `{"errors":[{"detail":"service temporarily unavailable"}]}`)
	}))
	defer srv.Close()

	c := buildFastClient(srv.URL, srv.URL)
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "503",
		"final error must identify the HTTP status code")
	assert.Equal(t, c.maxRetries, calls,
		"client must attempt exactly maxRetries times before giving up on 5xx")
}

func TestReport_ContextCancelled(t *testing.T) {
	// The handler sleeps longer than the client context so the request is
	// always aborted by context cancellation. CloseClientConnections() is
	// called before Close() to force-close any lingering TCP connections;
	// without this, srv.Close() can block indefinitely on Windows waiting
	// for the server-side connection goroutine to notice the client disconnect.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer func() {
		srv.CloseClientConnections()
		srv.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	c := buildClient(srv.URL, srv.URL)
	err := c.Report(ctx, &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	assert.Error(t, err)
}

func TestDoReport_InvalidURL(t *testing.T) {
	c := NewClient(ClientConfig{
		APIKey:    "test-key",
		ReportURL: "://bad-url",
		CheckURL:  defaultCheckURL,
	})
	_, _, _, err := c.doReport(context.Background(), "203.0.113.42", "15", "test", "")
	require.Error(t, err)
}

func TestCheckWhitelisted_RequestBuildError(t *testing.T) {
	c := NewClient(ClientConfig{
		APIKey:   "test-key",
		CheckURL: "://bad-url",
	})
	_, err := c.checkWhitelisted(context.Background(), "203.0.113.42")
	require.Error(t, err)
}

func TestCheckWhitelisted_NetworkError(t *testing.T) {
	c := NewClient(ClientConfig{
		APIKey:   "test-key",
		CheckURL: "http://127.0.0.1:1",
	})
	_, err := c.checkWhitelisted(context.Background(), "203.0.113.42")
	require.Error(t, err)
}

func TestReport_WithPrecheck_Whitelisted(t *testing.T) {
	checkCalled := false
	reportCalled := false

	mux := http.NewServeMux()
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		checkCalled = true
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{"isWhitelisted":true}}`)
	})
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		reportCalled = true
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{}}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := NewClient(ClientConfig{
		APIKey:    "test-key",
		Precheck:  true,
		ReportURL: srv.URL + "/report",
		CheckURL:  srv.URL + "/check",
	})

	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	require.ErrorIs(t, err, sink.ErrWhitelisted)
	assert.True(t, checkCalled)
	assert.False(t, reportCalled, "should not report whitelisted IPs")
}

func TestReport_WithPrecheck_NotWhitelisted(t *testing.T) {
	reportCalled := false

	mux := http.NewServeMux()
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{"isWhitelisted":false}}`)
	})
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		reportCalled = true
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{}}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := NewClient(ClientConfig{
		APIKey:    "test-key",
		Precheck:  true,
		ReportURL: srv.URL + "/report",
		CheckURL:  srv.URL + "/check",
	})

	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	require.NoError(t, err)
	assert.True(t, reportCalled, "should report non-whitelisted IPs")
}

func TestReport_WithPrecheck_CheckError_Proceeds(t *testing.T) {
	reportCalled := false

	mux := http.NewServeMux()
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		// Return invalid JSON to trigger an unmarshal error.
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `not json`)
	})
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		reportCalled = true
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{}}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := NewClient(ClientConfig{
		APIKey:    "test-key",
		Precheck:  true,
		ReportURL: srv.URL + "/report",
		CheckURL:  srv.URL + "/check",
	})

	// Check errors should be silently ignored and the report should proceed.
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"})
	require.NoError(t, err)
	assert.True(t, reportCalled, "should proceed with report when precheck fails")
}

func TestReport_StripsCIDR(t *testing.T) {
	var receivedIP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		receivedIP = r.FormValue("ip")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{}}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	// Value may arrive with CIDR suffix from CrowdSec LAPI.
	err := c.Report(context.Background(), &sink.Report{IP: "203.0.113.42/32", Scenario: "crowdsecurity/ssh-bf"})
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.42", receivedIP)
}

func TestCheckWhitelisted_Non200IsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded for this endpoint."}]}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	_, err := c.checkWhitelisted(context.Background(), "203.0.113.42")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "429")
}

func TestSleepWithContext_ZeroDuration(t *testing.T) {
	c := NewClient(ClientConfig{APIKey: "test-key"})
	require.NoError(t, c.sleepWithContext(context.Background(), 0))
}

func TestSleepWithContext_CustomSleepFn_Completes(t *testing.T) {
	c := NewClient(ClientConfig{
		APIKey:  "test-key",
		SleepFn: func(time.Duration) {}, // returns immediately
	})
	err := c.sleepWithContext(context.Background(), time.Millisecond)
	require.NoError(t, err)
}

func TestSleepWithContext_CustomSleepFn_CancelledByContext(t *testing.T) {
	started := make(chan struct{})
	c := NewClient(ClientConfig{
		APIKey: "test-key",
		SleepFn: func(d time.Duration) {
			close(started)
			time.Sleep(d) // real sleep — context cancel must unblock the caller
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.sleepWithContext(ctx, time.Hour)
	}()

	<-started // ensure sleepFn goroutine has started before cancelling
	cancel()

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("sleepWithContext did not return after context cancel")
	}
}

func TestExtractRetryAfter(t *testing.T) {
	tests := []struct {
		body     string
		expected int
	}{
		{`{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded. Try again in 42 seconds."}]}`, 42},
		{`{"errors":[{"detail":"Rate limit exceeded"}]}`, 0}, // no number -- no hint
		{`not json`, 0},
		{`{"errors":[{"detail":"Try again in 0 seconds."}]}`, 0}, // zero -- no hint
	}

	for _, tt := range tests {
		got := extractRetryAfter([]byte(tt.body))
		assert.Equal(t, tt.expected, got, "body=%s", tt.body)
	}
}

func TestExtractErrorDetail(t *testing.T) {
	body := `{"errors":[{"detail":"Duplicate report within last 15 minutes"}]}`
	assert.Equal(t, "Duplicate report within last 15 minutes", extractErrorDetail([]byte(body)))

	assert.Equal(t, "no detail", extractErrorDetail([]byte(`{}`)))
	assert.Equal(t, "no detail", extractErrorDetail([]byte(`not json`)))
}

func TestStripCIDR(t *testing.T) {
	assert.Equal(t, "203.0.113.42", stripCIDR("203.0.113.42/32"))
	assert.Equal(t, "203.0.113.42", stripCIDR("203.0.113.42"))
	assert.Equal(t, "2001:db8::1", stripCIDR("2001:db8::1/128"))
}

func TestStripAuthor(t *testing.T) {
	assert.Equal(t, "ssh-bf", stripAuthor("crowdsecurity/ssh-bf"))
	assert.Equal(t, "ssh-bf", stripAuthor("ssh-bf"))
	assert.Equal(t, "my-scenario", stripAuthor("myorg/sub/my-scenario"))
}

func TestFormatCategories(t *testing.T) {
	assert.Equal(t, "22,18", formatCategories([]int{22, 18}))
	assert.Equal(t, "15", formatCategories([]int{15}))
	assert.Equal(t, "", formatCategories([]int{}))
}

// TestRequestBodyFormat verifies the exact wire format expected by AbuseIPDB.
func TestRequestBodyFormat(t *testing.T) {
	var vals url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		vals = r.Form
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":{}}`)
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	_ = c.Report(context.Background(), &sink.Report{IP: "1.2.3.4", Scenario: "crowdsecurity/http-probing"})

	assert.Equal(t, "1.2.3.4", vals.Get("ip"))
	assert.NotEmpty(t, vals.Get("categories"))
	assert.Contains(t, vals.Get("comment"), "http-probing")
}

func TestReportTimestamp(t *testing.T) {
	now := time.Date(2026, 2, 17, 20, 30, 0, 0, time.UTC)
	tests := []struct {
		name       string
		receivedAt time.Time
		want       string
	}{
		{"not known", time.Time{}, ""},
		{"an hour ago", now.Add(-time.Hour), "2026-02-17T19:30:00+00:00"},
		{"another time zone", time.Date(2026, 2, 17, 15, 0, 0, 0, time.FixedZone("", -5*60*60)), "2026-02-17T20:00:00+00:00"},
		{"in the future", now.Add(time.Second), ""},
		{"at the age limit", now.Add(-maxTimestampAge), "2025-12-21T20:30:00+00:00"},
		{"over the age limit", now.Add(-maxTimestampAge - time.Second), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, reportTimestamp(tt.receivedAt, now))
		})
	}
}

func TestReport_TimestampOnlyForKnownReceiptTime(t *testing.T) {
	var form url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		form = r.PostForm
		fmt.Fprint(w, `{"data":{}}`)
	}))
	defer srv.Close()
	c := buildClient(srv.URL, srv.URL)

	require.NoError(t, c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf"}))
	assert.False(t, form.Has("timestamp"))

	receivedAt := time.Now().Add(-time.Hour).Truncate(time.Second)
	require.NoError(t, c.Report(context.Background(), &sink.Report{IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", ReceivedAt: receivedAt}))
	sent, err := time.Parse(time.RFC3339, form.Get("timestamp"))
	require.NoError(t, err)
	assert.True(t, sent.Equal(receivedAt), "sent %s, want %s", sent, receivedAt)
}

func TestReport_RefusedTimestampDoesNotLoseReport(t *testing.T) {
	tests := []struct {
		name      string
		refuseAll bool
		calls     int
	}{
		{"timestamp refused", false, 2},
		{"report refused", true, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if tt.refuseAll || r.FormValue("timestamp") != "" {
					w.WriteHeader(http.StatusUnprocessableEntity)
					fmt.Fprint(w, `{"errors":[{"detail":"The timestamp must be a date before or equal to now."}]}`)
					return
				}
				fmt.Fprint(w, `{"data":{}}`)
			}))
			defer srv.Close()

			err := buildClient(srv.URL, srv.URL).Report(context.Background(), &sink.Report{
				IP: "203.0.113.42", Scenario: "crowdsecurity/ssh-bf", ReceivedAt: time.Now().Add(-time.Hour),
			})

			assert.Equal(t, tt.calls, calls)
			if tt.refuseAll {
				var perm sink.ErrPermanent
				require.ErrorAs(t, err, &perm)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestReport_CommentFormat checks the comment does not include the author prefix.
func TestReport_CommentFormat(t *testing.T) {
	var comment string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		comment = r.FormValue("comment")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
	}))
	defer srv.Close()

	c := buildClient(srv.URL, srv.URL)
	_ = c.Report(context.Background(), &sink.Report{IP: "1.2.3.4", Scenario: "crowdsecurity/ssh-bf"})

	assert.Equal(t, "CrowdSec detection | scenario: ssh-bf", comment)
}
