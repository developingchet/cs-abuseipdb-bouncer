package storage

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"
	bolt "go.etcd.io/bbolt"
)

// Compile-time proof that BoltStore satisfies the Store interface.
var _ Store = (*BoltStore)(nil)

var (
	bucketQuota    = []byte("quota")
	bucketCooldown = []byte("cooldown")
	bucketRetry    = []byte("retry")
	bucketHandled  = []byte("handled")
	keyToday       = []byte("today")

	boltOpenFn                = bolt.Open
	marshalQuotaRecord        = json.Marshal
	marshalRetryEntry         = json.Marshal
	createBucketIfNotExistsFn = func(tx *bolt.Tx, name []byte) (*bolt.Bucket, error) {
		return tx.CreateBucketIfNotExists(name)
	}
	deleteBucketKeyFn = func(b *bolt.Bucket, key []byte) error {
		return b.Delete(key)
	}
)

// quotaRecord is the JSON shape stored in the quota bucket.
type quotaRecord struct {
	Count int    `json:"count"`
	Date  string `json:"date"`
}

// retryEntry is the JSON shape stored in the retry bucket.
type retryEntry struct {
	IP           string   `json:"ip"` // original IP (may differ from key due to sanitization)
	Scenario     string   `json:"scenario"`
	Type         string   `json:"type,omitempty"`
	ReceivedAt   int64    `json:"received_at,omitempty"` // Unix timestamp, 0 = unknown
	RetryAfter   int64    `json:"retry_after"`           // Unix timestamp
	Attempts     int      `json:"attempts"`
	ChargedOn    string   `json:"charged_on,omitempty"`
	DecisionKeys []string `json:"decisions,omitempty"`
}

func (e retryEntry) record(bucketKey string) RetryRecord {
	var receivedAt time.Time
	if e.ReceivedAt != 0 {
		receivedAt = time.Unix(e.ReceivedAt, 0)
	}
	return RetryRecord{
		BucketKey:    bucketKey,
		IP:           e.IP,
		Scenario:     e.Scenario,
		Type:         e.Type,
		ReceivedAt:   receivedAt,
		Attempts:     e.Attempts,
		ChargedOn:    e.ChargedOn,
		DecisionKeys: e.DecisionKeys,
	}
}

// BoltStore is an ACID bbolt-backed implementation of Store.
// It is safe for concurrent use.
type BoltStore struct {
	db       *bolt.DB
	limit    int
	cooldown time.Duration
}

// Open opens (or creates) a bbolt database at path and initialises the
// required buckets. limit is the daily report cap; cooldown is the per-IP
// suppression window.
func Open(path string, limit int, cooldown time.Duration) (*BoltStore, error) {
	db, err := boltOpenFn(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", path, err)
	}

	// Ensure buckets exist. A database from an earlier version gets the
	// missing ones here.
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bucketQuota, bucketCooldown, bucketRetry, bucketHandled} {
			if _, err := createBucketIfNotExistsFn(tx, name); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: init buckets: %w", err)
	}

	return &BoltStore{db: db, limit: limit, cooldown: cooldown}, nil
}

// --- Quota ---

func (s *BoltStore) QuotaAllow() bool {
	return s.QuotaCount() < s.limit
}

func (s *BoltStore) QuotaCount() int {
	rec := s.readQuota()
	return rec.Count
}

func (s *BoltStore) QuotaLimit() int { return s.limit }

func (s *BoltStore) QuotaRemaining() int {
	rem := s.limit - s.QuotaCount()
	if rem < 0 {
		return 0
	}
	return rem
}

func (s *BoltStore) QuotaRecord() error {
	today := utcDateString()
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketQuota)
		rec := decodeQuota(b.Get(keyToday))

		// Date rollover: reset count if stored date is stale.
		if rec.Date != today {
			rec = quotaRecord{Count: 0, Date: today}
		}
		rec.Count++

		data, err := marshalQuotaRecord(rec)
		if err != nil {
			return err
		}
		return b.Put(keyToday, data)
	})
}

func (s *BoltStore) QuotaRelease() error {
	today := utcDateString()
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketQuota)
		rec := decodeQuota(b.Get(keyToday))
		if rec.Date != today || rec.Count == 0 {
			return nil
		}
		rec.Count--

		data, err := marshalQuotaRecord(rec)
		if err != nil {
			return err
		}
		return b.Put(keyToday, data)
	})
}

func (s *BoltStore) readQuota() quotaRecord {
	var rec quotaRecord
	_ = s.db.View(func(tx *bolt.Tx) error {
		rec = decodeQuota(tx.Bucket(bucketQuota).Get(keyToday))
		return nil
	})
	// Reset if date is stale.
	if rec.Date != utcDateString() {
		rec.Count = 0
	}
	return rec
}

func decodeQuota(data []byte) quotaRecord {
	if len(data) == 0 {
		return quotaRecord{Date: utcDateString()}
	}
	var rec quotaRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		log.Warn().Err(err).Msg("quota record corrupt, resetting")
		return quotaRecord{Date: utcDateString()}
	}
	return rec
}

// --- Cooldown ---

func (s *BoltStore) CooldownAllow(ip string) bool {
	key := []byte(sanitizeIP(ip))
	var allow bool
	_ = s.db.View(func(tx *bolt.Tx) error {
		data := tx.Bucket(bucketCooldown).Get(key)
		if len(data) < 8 {
			allow = true
			return nil
		}
		expiry := int64(binary.BigEndian.Uint64(data))
		allow = time.Now().Unix() >= expiry
		return nil
	})
	return allow
}

func (s *BoltStore) CooldownRecord(ip string) error {
	key := []byte(sanitizeIP(ip))
	expiry := time.Now().Add(s.cooldown).Unix()
	val := make([]byte, 8)
	binary.BigEndian.PutUint64(val, uint64(expiry))
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketCooldown).Put(key, val)
	})
}

func (s *BoltStore) CooldownPrune() error {
	now := time.Now().Unix()
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketCooldown)
		c := b.Cursor()
		var toDelete [][]byte
		for k, v := c.First(); k != nil; k, v = c.Next() {
			if len(v) < 8 {
				toDelete = append(toDelete, append([]byte{}, k...))
				continue
			}
			expiry := int64(binary.BigEndian.Uint64(v))
			if now >= expiry {
				toDelete = append(toDelete, append([]byte{}, k...))
			}
		}
		for _, k := range toDelete {
			if err := deleteBucketKeyFn(b, k); err != nil {
				return err
			}
		}
		return nil
	})
}

// QuotaConsume atomically checks and consumes one quota unit in a single
// bolt.Update. Returns (true, nil) if allowed, (false, nil) if exhausted.
func (s *BoltStore) QuotaConsume() (bool, error) {
	today := utcDateString()
	allowed := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketQuota)
		rec := decodeQuota(b.Get(keyToday))
		if rec.Date != today {
			rec = quotaRecord{Count: 0, Date: today}
		}
		if rec.Count >= s.limit {
			return nil
		}
		rec.Count++
		allowed = true
		data, err := marshalQuotaRecord(rec)
		if err != nil {
			return err
		}
		return b.Put(keyToday, data)
	})
	return allowed, err
}

// CooldownConsume atomically checks and sets the cooldown for ip in a
// single bolt.Update. Returns (true, nil) if allowed, (false, nil) if active.
func (s *BoltStore) CooldownConsume(ip string) (bool, error) {
	key := []byte(sanitizeIP(ip))
	now := time.Now()
	allowed := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketCooldown)
		if data := b.Get(key); len(data) >= 8 {
			if now.Unix() < int64(binary.BigEndian.Uint64(data)) {
				return nil
			}
		}
		allowed = true
		val := make([]byte, 8)
		binary.BigEndian.PutUint64(val, uint64(now.Add(s.cooldown).Unix()))
		return b.Put(key, val)
	})
	return allowed, err
}

// Admit applies the cooldown and quota gates to ip in one bolt.Update, so
// concurrent workers cannot interleave between the two checks.
func (s *BoltStore) Admit(ip string) (Admission, error) {
	key := []byte(sanitizeIP(ip))
	now := time.Now()
	today := utcDateString()
	var result Admission
	err := s.db.Update(func(tx *bolt.Tx) error {
		cb := tx.Bucket(bucketCooldown)
		if data := cb.Get(key); len(data) >= 8 {
			if now.Unix() < int64(binary.BigEndian.Uint64(data)) {
				result = AdmitCooldown
				return nil
			}
		}

		qb := tx.Bucket(bucketQuota)
		rec := decodeQuota(qb.Get(keyToday))
		if rec.Date != today {
			rec = quotaRecord{Count: 0, Date: today}
		}
		if rec.Count >= s.limit {
			result = AdmitQuotaExhausted
			return nil
		}

		rec.Count++
		data, err := marshalQuotaRecord(rec)
		if err != nil {
			return err
		}
		val := make([]byte, 8)
		binary.BigEndian.PutUint64(val, uint64(now.Add(s.cooldown).Unix()))
		if err := cb.Put(key, val); err != nil {
			return err
		}
		result = AdmitGranted
		return qb.Put(keyToday, data)
	})
	if err != nil {
		return 0, err
	}
	return result, nil
}

// --- Handled decisions ---

func (s *BoltStore) DecisionHandled(key string) bool {
	var handled bool
	_ = s.db.View(func(tx *bolt.Tx) error {
		handled = tx.Bucket(bucketHandled).Get([]byte(key)) != nil
		return nil
	})
	return handled
}

func (s *BoltStore) MarkDecisionsHandled(endsAt map[string]time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketHandled)
		for key, end := range endsAt {
			val := make([]byte, 8)
			binary.BigEndian.PutUint64(val, uint64(end.Unix()))
			if err := b.Put([]byte(key), val); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *BoltStore) DecisionPrune() error {
	now := time.Now().Unix()
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketHandled)
		c := b.Cursor()
		var forget, active []handledDecision
		for k, v := c.First(); k != nil; k, v = c.Next() {
			d := handledDecision{key: string(k)}
			if len(v) >= 8 {
				d.endsAt = int64(binary.BigEndian.Uint64(v))
			}
			if now >= d.endsAt {
				forget = append(forget, d)
				continue
			}
			active = append(active, d)
		}
		for _, d := range append(forget, excessDecisions(active)...) {
			if err := deleteBucketKeyFn(b, []byte(d.key)); err != nil {
				return err
			}
		}
		return nil
	})
}

// --- Retry queue ---

// RetryEnqueue persists rec for retry after retryAfter, replacing any existing
// entry for the same IP.
func (s *BoltStore) RetryEnqueue(rec RetryRecord, retryAfter time.Time) error {
	key := []byte(sanitizeIP(rec.IP))
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketRetry)
		data, err := marshalRetryEntry(rec.entry(retryAfter))
		if err != nil {
			return err
		}
		return b.Put(key, data)
	})
}

// RetryDequeue returns up to limit entries whose retryAfter <= now.Unix().
func (s *BoltStore) RetryDequeue(now time.Time, limit int) ([]RetryRecord, error) {
	nowUnix := now.Unix()
	var records []RetryRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketRetry)
		c := b.Cursor()
		for k, v := c.First(); k != nil && len(records) < limit; k, v = c.Next() {
			var e retryEntry
			if err := json.Unmarshal(v, &e); err != nil {
				log.Warn().Err(err).Str("key", string(k)).Msg("retry entry corrupt, skipping")
				continue
			}
			if e.RetryAfter <= nowUnix {
				records = append(records, e.record(string(k)))
			}
		}
		return nil
	})
	return records, err
}

// readRetry returns the entry for ip. ok is false when there is none or it is
// corrupt.
func (s *BoltStore) readRetry(ip string) (e retryEntry, ok bool) {
	_ = s.db.View(func(tx *bolt.Tx) error {
		ok = json.Unmarshal(tx.Bucket(bucketRetry).Get([]byte(sanitizeIP(ip))), &e) == nil
		return nil
	})
	return e, ok
}

func (s *BoltStore) RetryDue(ip string, now time.Time) bool {
	e, ok := s.readRetry(ip)
	return ok && e.RetryAfter <= now.Unix()
}

// RetryDelete removes the entry for ip from the retry bucket. It runs after
// every report, so it starts a write transaction only when there is an entry.
func (s *BoltStore) RetryDelete(ip string) error {
	if _, ok := s.readRetry(ip); !ok {
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return deleteBucketKeyFn(tx.Bucket(bucketRetry), []byte(sanitizeIP(ip)))
	})
}

func (s *BoltStore) RetryDrop(ip string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return dropRetryEntry(tx, []byte(sanitizeIP(ip)))
	})
}

// dropRetryEntry removes the retry entry under key and the records that its
// decisions were handled.
func dropRetryEntry(tx *bolt.Tx, key []byte) error {
	b := tx.Bucket(bucketRetry)
	var e retryEntry
	if err := json.Unmarshal(b.Get(key), &e); err == nil {
		for _, decisionKey := range e.DecisionKeys {
			if err := deleteBucketKeyFn(tx.Bucket(bucketHandled), []byte(decisionKey)); err != nil {
				return err
			}
		}
	}
	return deleteBucketKeyFn(b, key)
}

// RetryCount returns the number of entries in the retry bucket.
func (s *BoltStore) RetryCount() (int, error) {
	var count int
	err := s.db.View(func(tx *bolt.Tx) error {
		count = tx.Bucket(bucketRetry).Stats().KeyN
		return nil
	})
	return count, err
}

// RetryPrune drops retry entries whose retryAfter timestamp is older than
// olderThan, preventing unbounded growth after a crash or long rate-limit period.
func (s *BoltStore) RetryPrune(olderThan time.Time) error {
	threshold := olderThan.Unix()
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketRetry)
		c := b.Cursor()
		var toDelete [][]byte
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var e retryEntry
			if err := json.Unmarshal(v, &e); err != nil {
				toDelete = append(toDelete, append([]byte{}, k...))
				continue
			}
			if e.RetryAfter < threshold {
				toDelete = append(toDelete, append([]byte{}, k...))
			}
		}
		for _, k := range toDelete {
			if err := dropRetryEntry(tx, k); err != nil {
				return err
			}
		}
		return nil
	})
}

// DBPath returns the filesystem path of the database file.
func (s *BoltStore) DBPath() string { return s.db.Path() }

// Close cleanly closes the underlying bbolt database.
func (s *BoltStore) Close() error { return s.db.Close() }
