package storage

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
)

func TestHandledDecisions(t *testing.T) {
	stores := map[string]func(t *testing.T) Store{
		"bolt":   func(t *testing.T) Store { return newTestStore(t, 10, time.Minute) },
		"memory": func(*testing.T) Store { return NewMemStore(10, time.Minute) },
	}
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			assert.False(t, s.DecisionHandled("uuid:a"))

			require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": time.Now().Add(time.Hour)}))
			require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:ended": time.Now().Add(-time.Second)}))
			assert.True(t, s.DecisionHandled("uuid:a"))
			assert.False(t, s.DecisionHandled("uuid:b"))

			require.NoError(t, s.DecisionPrune())
			assert.True(t, s.DecisionHandled("uuid:a"), "remembered until the decision ends")
			assert.False(t, s.DecisionHandled("uuid:ended"))
		})

		t.Run(name+" is bounded", func(t *testing.T) {
			orig := maxHandledDecisions
			maxHandledDecisions = 2
			t.Cleanup(func() { maxHandledDecisions = orig })

			s := open(t)
			require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:3h": time.Now().Add(3 * time.Hour)}))
			require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:1h": time.Now().Add(time.Hour)}))
			require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:2h": time.Now().Add(2 * time.Hour)}))

			require.NoError(t, s.DecisionPrune())
			assert.False(t, s.DecisionHandled("uuid:1h"), "the first to end is forgotten")
			assert.True(t, s.DecisionHandled("uuid:2h"))
			assert.True(t, s.DecisionHandled("uuid:3h"))
		})
	}
}

// bbolt refuses an empty key, which stands in for any failed write.
func TestBoltStore_MarkDecisionsHandled_AllOrNone(t *testing.T) {
	s := newTestStore(t, 10, time.Minute)
	end := time.Now().Add(time.Hour)

	require.Error(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": end, "": end}))
	assert.False(t, s.DecisionHandled("uuid:a"))

	require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": end, "uuid:b": end}))
	assert.True(t, s.DecisionHandled("uuid:a"))
	assert.True(t, s.DecisionHandled("uuid:b"))
}

func TestBoltStore_HandledDecisionsPersistAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Open(path, 10, time.Minute)
	require.NoError(t, err)
	require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": time.Now().Add(time.Hour)}))
	require.NoError(t, s.Close())

	s, err = Open(path, 10, time.Minute)
	require.NoError(t, err)
	defer s.Close()
	assert.True(t, s.DecisionHandled("uuid:a"))
}

func TestBoltStore_DecisionPrune_CorruptValue(t *testing.T) {
	s := newTestStore(t, 10, time.Minute)
	require.NoError(t, s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketHandled).Put([]byte("uuid:short"), []byte{1})
	}))

	require.NoError(t, s.DecisionPrune())
	assert.False(t, s.DecisionHandled("uuid:short"))
}

func TestBoltStore_DecisionPrune_DeleteError(t *testing.T) {
	installBoltSeams(t)
	s := newTestStore(t, 10, time.Minute)
	require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:ended": time.Now().Add(-time.Second)}))

	deleteBucketKeyFn = func(*bolt.Bucket, []byte) error { return errors.New("delete failed") }
	assert.ErrorContains(t, s.DecisionPrune(), "delete failed")
}

// A database written before handled decisions were remembered has only the
// quota, cooldown and retry buckets.
func TestOpen_DatabaseWithoutHandledBucket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := bolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bucketQuota, bucketCooldown, bucketRetry} {
			if _, err := tx.CreateBucket(name); err != nil {
				return err
			}
		}
		quota := `{"count":7,"date":"` + utcDateString() + `"}`
		if err := tx.Bucket(bucketQuota).Put(keyToday, []byte(quota)); err != nil {
			return err
		}
		entry := `{"ip":"203.0.113.42","scenario":"crowdsecurity/ssh-bf","retry_after":1739837130,"attempts":2}`
		return tx.Bucket(bucketRetry).Put([]byte("203.0.113.42"), []byte(entry))
	}))
	require.NoError(t, db.Close())

	s, err := Open(path, 10, time.Minute)
	require.NoError(t, err)
	defer s.Close()
	assert.Equal(t, 7, s.QuotaCount())
	assert.False(t, s.DecisionHandled("uuid:a"))
	require.NoError(t, s.MarkDecisionsHandled(map[string]time.Time{"uuid:a": time.Now().Add(time.Hour)}))

	due, err := s.RetryDequeue(time.Now(), 10)
	require.NoError(t, err)
	require.Len(t, due, 1)
	assert.Equal(t, "203.0.113.42", due[0].IP)
	assert.Equal(t, 2, due[0].Attempts)
	assert.True(t, due[0].ReceivedAt.IsZero())
}
