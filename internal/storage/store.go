package storage

import (
	"cmp"
	"slices"
	"time"
)

// Store is the single persistence abstraction replacing *state.Quota and
// *state.Cooldown. Implementations must be safe for concurrent use.
type Store interface {
	QuotaAllow() bool
	QuotaCount() int
	QuotaLimit() int
	QuotaRemaining() int // limit - count, clamped to zero
	QuotaRecord() error

	// QuotaRelease returns one unit of today's quota for a decision that was
	// admitted but deliberately not reported. A count already at zero, or a
	// count from a previous day, is left unchanged.
	QuotaRelease() error

	// QuotaConsume atomically checks and consumes one quota unit in a single
	// bolt.Update. Returns (true, nil) if allowed, (false, nil) if exhausted.
	QuotaConsume() (bool, error)

	CooldownAllow(ip string) bool
	CooldownRecord(ip string) error
	CooldownPrune() error

	// CooldownConsume atomically checks and sets the cooldown for ip in a
	// single bolt.Update. Returns (true, nil) if allowed, (false, nil) if active.
	CooldownConsume(ip string) (bool, error)

	// Admit applies the per-IP cooldown and the daily quota to ip in a single
	// transaction. The cooldown is checked first, so a cooldown hit never
	// consumes quota; nothing is written unless both gates pass, so an
	// exhausted quota never adds a cooldown entry. On AdmitGranted the
	// cooldown for ip is set and one quota unit is consumed.
	Admit(ip string) (Admission, error)

	// DecisionHandled reports whether MarkDecisionsHandled was called for the
	// decision identified by key.
	DecisionHandled(key string) bool

	// MarkDecisionsHandled remembers that the decisions in endsAt, a map from
	// decision key to end time, need no further report, so that the full
	// decision list the LAPI sends after a restart does not report them again.
	// Each is remembered until it ends. Either all are recorded or none.
	MarkDecisionsHandled(endsAt map[string]time.Time) error

	// DecisionPrune forgets handled decisions that have ended. When more than
	// maxHandledDecisions remain, the ones that end first are forgotten too.
	DecisionPrune() error

	// RetryEnqueue persists a failed decision for later retry, replacing any
	// existing entry for rec.IP. retryAfter is the wall-clock time after which
	// the decision may be retried. rec.BucketKey is ignored.
	RetryEnqueue(rec RetryRecord, retryAfter time.Time) error

	// RetryDequeue returns up to limit entries whose retryAfter <= now.
	RetryDequeue(now time.Time, limit int) ([]RetryRecord, error)

	// RetryDue reports whether an entry for ip is queued with retryAfter <= now.
	RetryDue(ip string, now time.Time) bool

	// RetryDelete removes the entry for ip once nothing more has to be sent
	// for it. It is a no-op if there is none.
	RetryDelete(ip string) error

	// RetryDrop removes an entry that was not delivered, identified by its IP
	// or BucketKey, and forgets that its decisions were handled, so that they
	// are reported after a restart if they are still active then.
	RetryDrop(ip string) error

	// RetryCount returns the total number of entries in the retry queue.
	RetryCount() (int, error)

	// RetryPrune drops, as RetryDrop does, entries whose retryAfter timestamp
	// is older than olderThan. This prevents the retry bucket from growing unboundedly after
	// a crash or prolonged rate-limit period.
	RetryPrune(olderThan time.Time) error

	// DBPath returns the filesystem path of the database file ("" for in-memory).
	DBPath() string

	Close() error
}

// Admission is the outcome of Store.Admit. The zero value is returned with
// an error.
type Admission int

const (
	// AdmitGranted means the cooldown was set and a quota unit consumed.
	AdmitGranted Admission = iota + 1
	// AdmitCooldown means ip is still inside its cooldown window.
	AdmitCooldown
	// AdmitQuotaExhausted means today's quota is used up.
	AdmitQuotaExhausted
)

// maxHandledDecisions bounds how many handled decisions are remembered (about
// 10 MB of state.db). A variable so that tests can lower it.
var maxHandledDecisions = 100_000

// handledDecision is one remembered decision and its Unix end time.
type handledDecision struct {
	key    string
	endsAt int64
}

// excessDecisions returns the decisions to forget so that at most
// maxHandledDecisions remain, those that end first.
func excessDecisions(handled []handledDecision) []handledDecision {
	excess := len(handled) - maxHandledDecisions
	if excess <= 0 {
		return nil
	}
	slices.SortFunc(handled, func(a, b handledDecision) int { return cmp.Compare(a.endsAt, b.endsAt) })
	return handled[:excess]
}

// RetryRecord is a single entry of the retry queue. Type, ReceivedAt, ChargedOn
// and DecisionKeys are empty in entries queued by versions that did not store
// them.
type RetryRecord struct {
	BucketKey    string // sanitized key the entry is stored under
	IP           string // original unsanitized IP for the HTTP call
	Scenario     string
	Type         string    // decision type (ban, captcha, ...)
	ReceivedAt   time.Time // when the decision was first received, to the second
	Attempts     int       // delivery attempts already made, so callers can cap them
	ChargedOn    string    // QuotaDate of the day whose quota paid for the report
	DecisionKeys []string  // keys, passed to MarkDecisionsHandled, of the decisions the report covers
}

func (r RetryRecord) entry(retryAfter time.Time) retryEntry {
	var receivedAt int64
	if !r.ReceivedAt.IsZero() {
		receivedAt = r.ReceivedAt.Unix()
	}
	return retryEntry{
		IP:           r.IP,
		Scenario:     r.Scenario,
		Type:         r.Type,
		ReceivedAt:   receivedAt,
		RetryAfter:   retryAfter.Unix(),
		Attempts:     r.Attempts,
		ChargedOn:    r.ChargedOn,
		DecisionKeys: r.DecisionKeys,
	}
}

// sanitizeIP replaces characters that are invalid or ambiguous in bbolt keys.
// Strip CIDR suffix and replace IPv6 colons with underscores.
func sanitizeIP(ip string) string {
	// Strip CIDR suffix if present.
	for i := 0; i < len(ip); i++ {
		if ip[i] == '/' {
			ip = ip[:i]
			break
		}
	}
	// Replace colons (IPv6) with underscores.
	result := make([]byte, len(ip))
	for i := 0; i < len(ip); i++ {
		if ip[i] == ':' {
			result[i] = '_'
		} else {
			result[i] = ip[i]
		}
	}
	return string(result)
}

// QuotaDate returns the UTC day of t as "YYYY-MM-DD". The daily quota is
// counted per such day.
func QuotaDate(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}

// utcDateString returns the current UTC date as "YYYY-MM-DD".
func utcDateString() string {
	return QuotaDate(time.Now())
}
