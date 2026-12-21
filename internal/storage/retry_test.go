package storage

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

// eachStore runs test against both Store implementations.
func eachStore(t *testing.T, test func(t *testing.T, s Store)) {
	t.Helper()
	t.Run("bolt", func(t *testing.T) { test(t, newTestStore(t, 10, time.Minute)) })
	t.Run("memory", func(t *testing.T) { test(t, NewMemStore(10, time.Minute)) })
}

func TestRetryRecord_RoundTrip(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		rec := RetryRecord{
			IP: "2001:db8::1", Scenario: "crowdsecurity/ssh-bf", Type: "ban", ReceivedAt: time.Unix(1771360200, 0),
			Attempts: 2, ChargedOn: "2026-02-17", DecisionKeys: []string{"uuid:a", "uuid:b"},
		}
		require.NoError(t, s.RetryEnqueue(rec, time.Now()))

		got, err := s.RetryDequeue(time.Now(), 10)
		require.NoError(t, err)
		rec.BucketKey = "2001_db8__1"
		assert.Equal(t, []RetryRecord{rec}, got)
	})
}

func TestRetryRecord_UnknownReceiptTimeStaysZero(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		require.NoError(t, s.RetryEnqueue(RetryRecord{IP: "203.0.113.42"}, time.Now()))

		got, err := s.RetryDequeue(time.Now(), 10)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.True(t, got[0].ReceivedAt.IsZero())
	})
}

func TestRetryDue(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		now := time.Now()
		assert.False(t, s.RetryDue("2001:db8::1", now), "no entry")

		require.NoError(t, s.RetryEnqueue(RetryRecord{IP: "2001:db8::1"}, now.Add(time.Hour)))
		assert.False(t, s.RetryDue("2001:db8::1", now))
		assert.True(t, s.RetryDue("2001:db8::1", now.Add(time.Hour)))
	})
}

func TestRetryDelete_KeepsDecisionHandled(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		require.NoError(t, s.RetryDelete("2001:db8::1"), "no entry")

		require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": time.Now().Add(time.Hour)}))
		require.NoError(t, s.RetryEnqueue(RetryRecord{IP: "2001:db8::1", DecisionKeys: []string{"uuid:a"}}, time.Now()))
		require.NoError(t, s.RetryDelete("2001:db8::1"))

		assert.False(t, s.RetryDue("2001:db8::1", time.Now()))
		assert.True(t, s.DecisionHandled("uuid:a"))
	})
}

func TestRetryDrop_ForgetsDecisions(t *testing.T) {
	drops := map[string]func(s Store) error{
		"by IP":         func(s Store) error { return s.RetryDrop("2001:db8::1") },
		"by bucket key": func(s Store) error { return s.RetryDrop("2001_db8__1") },
		"by age":        func(s Store) error { return s.RetryPrune(time.Now()) },
	}
	for name, drop := range drops {
		t.Run(name, func(t *testing.T) {
			eachStore(t, func(t *testing.T, s Store) {
				require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": time.Now().Add(time.Hour)}))
				require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:b": time.Now().Add(time.Hour)}))
				require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:c": time.Now().Add(time.Hour)}))
				rec := RetryRecord{IP: "2001:db8::1", DecisionKeys: []string{"uuid:a", "uuid:c"}}
				require.NoError(t, s.RetryEnqueue(rec, time.Now().Add(-time.Hour)))

				require.NoError(t, drop(s))

				count, err := s.RetryCount()
				require.NoError(t, err)
				assert.Zero(t, count)
				assert.False(t, s.DecisionHandled("uuid:a"))
				assert.False(t, s.DecisionHandled("uuid:c"))
				assert.True(t, s.DecisionHandled("uuid:b"))
			})
		})
	}
}

func TestBoltStore_RetryDrop_DeleteErrorKeepsEntry(t *testing.T) {
	installBoltSeams(t)
	s := newTestStore(t, 10, time.Minute)
	require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": time.Now().Add(time.Hour)}))
	require.NoError(t, s.RetryEnqueue(RetryRecord{IP: "203.0.113.42", DecisionKeys: []string{"uuid:a"}}, time.Now()))

	deleteBucketKeyFn = func(*bolt.Bucket, []byte) error { return errors.New("delete failed") }
	require.ErrorContains(t, s.RetryDrop("203.0.113.42"), "delete failed")

	assert.True(t, s.RetryDue("203.0.113.42", time.Now()))
	assert.True(t, s.DecisionHandled("uuid:a"))
}
