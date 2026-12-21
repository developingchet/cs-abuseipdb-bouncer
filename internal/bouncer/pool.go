package bouncer

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/decision"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/metrics"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/sink"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/telemetry"
)

const (
	// maxDeliveryAttempts bounds how many times one decision is sent before it
	// is dropped (the first attempt plus retries from the retry queue).
	maxDeliveryAttempts = 6
	// Transient failures are retried after retryBaseDelay, doubling per
	// attempt up to retryMaxDelay.
	retryBaseDelay = time.Minute
	retryMaxDelay  = 30 * time.Minute
	// shutdownRetryDelay is used for reports interrupted by shutdown so they
	// are delivered soon after the next start.
	shutdownRetryDelay = 10 * time.Second
	// retryLease is how long a queued report stays out of the queue once a
	// worker starts to send it. It is longer than any send takes, and it is the
	// delay before the next attempt when the outcome could not be recorded.
	retryLease = 5 * time.Minute
)

// workerJob is one report to send.
type workerJob struct {
	d *decision.Decision // the decision the report describes
	// others holds further new decisions for the same address, which the
	// report covers too.
	others  []*decision.Decision
	isRetry bool
	// attempts is the number of delivery attempts made for d: 0 for a fresh
	// decision, RetryRecord.Attempts for a retry. processJob counts the
	// attempt it is about to make.
	attempts int
	// chargedOn is the storage.QuotaDate of the day whose quota paid for d.
	chargedOn string
	// decisionKeys holds the Decision.Key of d and others. A retry carries
	// them over from the queue, which does not store the IDs and UUIDs
	// themselves.
	decisionKeys []string
}

// add makes job cover other, a decision for the same address, and picks the
// one of the two that the report describes.
func (job *workerJob) add(other *decision.Decision) {
	if describesBetter(other, job.d) {
		job.d, other = other, job.d
	}
	job.others = append(job.others, other)
}

// describesBetter reports whether a, rather than b, supplies the scenario and
// categories of a report that covers both. A detection names the attack, while
// a manual decision carries whatever the operator wrote, so a detection goes
// first. Otherwise it is the decision that ends last, the one the LAPI itself
// selects when it sends a single decision per address.
func describesBetter(a, b *decision.Decision) bool {
	if a.Origin != b.Origin {
		return a.Origin == "crowdsec"
	}
	return a.EndsAt.After(b.EndsAt)
}

// decisionCount returns how many decisions the report covers.
func (job workerJob) decisionCount() float64 { return float64(1 + len(job.others)) }

// handledUntil maps the key of each decision in job to its end. Decisions
// without an identity are left out; that includes retries, whose decisions
// were remembered when they were queued.
func (job workerJob) handledUntil() map[string]time.Time {
	ends := make(map[string]time.Time, 1+len(job.others))
	for _, d := range append([]*decision.Decision{job.d}, job.others...) {
		if key := d.Key(); key != "" {
			ends[key] = d.EndsAt
		}
	}
	return ends
}

// retryRecord returns the retry queue entry for job.
func (job workerJob) retryRecord() storage.RetryRecord {
	return storage.RetryRecord{
		IP:           job.d.Value,
		Scenario:     job.d.Scenario,
		Type:         job.d.Type,
		ReceivedAt:   job.d.ReceivedAt,
		Attempts:     job.attempts,
		ChargedOn:    job.chargedOn,
		DecisionKeys: job.decisionKeys,
	}
}

type workerPool struct {
	jobCh   chan workerJob
	wg      sync.WaitGroup
	store   storage.Store
	sinks   []sink.Sink
	counter *telemetry.Counter
	health  *healthState

	// retrying holds the IPs of submitted retries whose outcome is not known
	// yet. Their entries are still in the store, and still due until a worker
	// takes them up.
	retrying sync.Map
}

// newWorkerPool creates and starts count worker goroutines, each reading from a
// buffered channel of capacity buf. Workers are stopped by cancelling ctx and
// then calling stop().
func newWorkerPool(
	ctx context.Context,
	count, buf int,
	store storage.Store,
	sinks []sink.Sink,
	counter *telemetry.Counter,
	health *healthState,
) *workerPool {
	p := &workerPool{
		jobCh:   make(chan workerJob, buf),
		store:   store,
		sinks:   sinks,
		counter: counter,
		health:  health,
	}
	for i := 0; i < count; i++ {
		p.wg.Add(1)
		go p.runWorker(ctx)
	}
	return p
}

// submit enqueues a job non-blocking. Returns false if the buffer is full and
// the job was dropped. Callers must not call submit after stop.
func (p *workerPool) submit(job workerJob) bool {
	select {
	case p.jobCh <- job:
		return true
	default:
		metrics.DecisionsSkipped.WithLabelValues("buffer_full").Add(job.decisionCount())
		return false
	}
}

// submitRetry enqueues a retry non-blocking, unless the same entry is still
// being processed. Returns false if the buffer is full; nothing is lost then,
// as the entry is still in the store. Callers must not call it after stop.
func (p *workerPool) submitRetry(job workerJob) bool {
	if _, busy := p.retrying.LoadOrStore(job.d.Value, struct{}{}); busy {
		return true
	}
	select {
	case p.jobCh <- job:
		metrics.RetryAttempts.Inc()
		return true
	default:
		p.retrying.Delete(job.d.Value)
		return false
	}
}

// stop closes the job channel and waits for all workers to finish draining it.
// Every goroutine that calls submit or submitRetry must have exited before
// stop is called.
func (p *workerPool) stop() {
	close(p.jobCh)
	p.wg.Wait()
}

func (p *workerPool) runWorker(ctx context.Context) {
	defer p.wg.Done()
	for job := range p.jobCh {
		p.processJob(ctx, job)
	}
}

func (p *workerPool) processJob(ctx context.Context, job workerJob) {
	d := job.d

	if job.isRetry {
		defer p.retrying.Delete(d.Value)
		if !p.admitRetry(&job) {
			return
		}
	} else {
		job.decisionKeys = slices.Sorted(maps.Keys(job.handledUntil()))
		job.chargedOn = storage.QuotaDate(time.Now())
		if !p.admit(job) {
			return
		}
		job.attempts++
	}

	r := &sink.Report{
		IP:       d.Value,
		Scenario: d.Scenario,
	}
	if job.isRetry {
		r.ReceivedAt = d.ReceivedAt
	}

	var result reportOutcome
	for _, s := range p.sinks {
		o := p.reportTo(ctx, s, r, job.attempts)
		result.accepted = result.accepted || o.accepted
		result.duplicate = result.duplicate || o.duplicate
		result.retryDelay = max(result.retryDelay, o.retryDelay)
	}

	if job.isRetry && (result.accepted || result.duplicate) {
		p.restartCooldown(d.Value)
	}
	if result.retryDelay == 0 {
		p.endRetry(d.Value)
	}
	if result.retryDelay == 0 || p.scheduleRetry(job, result.retryDelay) {
		p.markHandled(job)
	}

	if result.accepted {
		metrics.ReportsSent.Inc()
		metrics.QuotaRemaining.Set(float64(p.store.QuotaRemaining()))
		if p.counter != nil {
			p.counter.IncProcessed()
		}
	}
}

// admit applies the stateful cooldown and quota gates to a job with fresh
// decisions. Retries go through admitRetry instead.
func (p *workerPool) admit(job workerJob) bool {
	ip := job.d.Value
	result, err := p.store.Admit(ip)
	if err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("admission error")
		return false
	}
	switch result {
	case storage.AdmitGranted:
		// The report for job.d starts the cooldown that holds the others back.
		metrics.DecisionsSkipped.WithLabelValues("cooldown").Add(float64(len(job.others)))
		return true
	case storage.AdmitCooldown:
		metrics.DecisionsSkipped.WithLabelValues("cooldown").Add(job.decisionCount())
		log.Debug().Str("ip", ip).Msg("decision filtered (cooldown)")
		p.markHandled(job)
	case storage.AdmitQuotaExhausted:
		metrics.DecisionsSkipped.WithLabelValues("quota").Add(job.decisionCount())
		log.Debug().Str("ip", ip).Msg("decision filtered (quota)")
	}
	return false
}

// admitRetry decides whether a queued decision is sent now, and counts the
// attempt. The cooldown was set on the first attempt and is not checked again.
// The quota unit counts for the day it was charged on, so a retry on a later day
// needs another one.
//
// The attempt is written to the store before the report is sent, with the entry
// moved ahead by retryLease. When that write fails nothing is sent: an entry
// that cannot be updated would otherwise stay due, and be sent at every check
// for as long as the store is not writable.
func (p *workerPool) admitRetry(job *workerJob) bool {
	ip := job.d.Value
	now := time.Now()
	if !p.store.RetryDue(ip, now) {
		// A newer decision for the IP was reported or queued in the meantime.
		return false
	}
	if job.attempts >= maxDeliveryAttempts {
		// The outcome of the last attempt was never recorded.
		p.dropExhausted(*job)
		return false
	}
	charged := false
	if today := storage.QuotaDate(now); job.chargedOn != today {
		ok, err := p.store.QuotaConsume()
		if err != nil {
			log.Warn().Err(err).Str("ip", ip).Msg("could not charge a retry to today's quota; it stays queued")
			return false
		}
		if !ok {
			p.postponeRetry(*job, nextQuotaDay(now))
			return false
		}
		charged = true
		job.chargedOn = today
		metrics.QuotaRemaining.Set(float64(p.store.QuotaRemaining()))
	}
	job.attempts++
	if err := p.store.RetryEnqueue(job.retryRecord(), now.Add(retryLease)); err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("could not record a retry attempt; the report is not sent and stays queued")
		if charged {
			p.releaseQuota(ip)
		}
		return false
	}
	return true
}

// postponeRetry moves a retry that found the daily quota used up to until,
// without counting an attempt.
func (p *workerPool) postponeRetry(job workerJob, until time.Time) {
	if err := p.store.RetryEnqueue(job.retryRecord(), until); err != nil {
		log.Warn().Err(err).Str("ip", job.d.Value).Msg("could not postpone a retry; it stays queued")
		return
	}
	log.Debug().Str("ip", job.d.Value).Time("retry_at", until).Msg("daily quota used up, retry postponed")
}

// nextQuotaDay returns the start of the UTC day after t.
func nextQuotaDay(t time.Time) time.Time {
	return t.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
}

// restartCooldown starts the cooldown for ip again after a retry. The one set
// on the first attempt can have expired by the time the report is delivered.
func (p *workerPool) restartCooldown(ip string) {
	if err := p.store.CooldownRecord(ip); err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("could not start the cooldown after a retry; a new decision may be reported too soon")
	}
}

// endRetry removes the queue entry for ip once a report for it needs no
// further attempt. For a fresh decision that is an entry an earlier decision
// left behind, which would only send a second report. If the entry cannot be
// removed, maxDeliveryAttempts still bounds how often it is sent.
func (p *workerPool) endRetry(ip string) {
	if err := p.store.RetryDelete(ip); err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("could not remove a queued retry; it may be reported again")
	}
}

// markHandled remembers every decision of job until it ends, so that a restart
// does not report it again.
func (p *workerPool) markHandled(job workerJob) {
	ends := job.handledUntil()
	if len(ends) == 0 {
		return
	}
	if err := p.store.MarkDecisionsHandled(ends); err != nil {
		log.Warn().Err(err).Str("ip", job.d.Value).Msg("could not remember the decision; a restart may report it again")
	}
}

// reportOutcome is the result of sending one report.
type reportOutcome struct {
	accepted   bool
	duplicate  bool          // refused because the address was reported recently
	retryDelay time.Duration // delay before the next attempt, 0 = do not retry
}

// reportTo sends r to one sink and classifies the outcome.
func (p *workerPool) reportTo(ctx context.Context, s sink.Sink, r *sink.Report, attempt int) reportOutcome {
	err := s.Report(ctx, r)
	var rl sink.ErrRateLimit
	var perm sink.ErrPermanent

	switch {
	case err == nil:
		p.health.recordSinkOK()
		metrics.LastReportSuccess.SetToCurrentTime()
		log.Info().Str("ip", r.IP).Str("sink", s.Name()).Msg("reported")
		return reportOutcome{accepted: true}

	case errors.Is(err, sink.ErrDuplicate):
		p.health.recordSinkOK()
		metrics.DecisionsSkipped.WithLabelValues("duplicate").Inc()
		log.Debug().Str("ip", r.IP).Str("sink", s.Name()).Msg("already reported within the upstream dedup window")
		return reportOutcome{duplicate: true}

	case errors.Is(err, sink.ErrWhitelisted):
		p.health.recordSinkOK()
		metrics.DecisionsSkipped.WithLabelValues("abuseipdb_whitelisted").Inc()
		log.Info().Str("ip", r.IP).Str("sink", s.Name()).Msg("skipped: whitelisted by AbuseIPDB")
		p.releaseQuota(r.IP)
		return reportOutcome{}

	case errors.As(err, &rl):
		p.health.recordSinkOK()
		return reportOutcome{retryDelay: max(rl.RetryAfter, time.Second)}

	case errors.As(err, &perm):
		p.health.recordSinkOK()
		metrics.DecisionsSkipped.WithLabelValues("rejected").Inc()
		log.Error().Err(err).Str("sink", s.Name()).Str("ip", r.IP).Msg("report rejected -- dropped")
		return reportOutcome{}

	case ctx.Err() != nil:
		// Shutting down: keep the decision for the next start.
		log.Warn().Err(err).Str("sink", s.Name()).Str("ip", r.IP).Msg("report interrupted by shutdown")
		return reportOutcome{retryDelay: shutdownRetryDelay}

	default:
		p.health.recordSinkFailure()
		log.Error().Err(err).Str("sink", s.Name()).Str("ip", r.IP).Msg("report failed")
		return reportOutcome{retryDelay: transientRetryDelay(attempt)}
	}
}

// releaseQuota gives back the quota unit charged for a decision that was not
// reported. The cooldown stays, so the IP is not checked again until it
// expires.
func (p *workerPool) releaseQuota(ip string) {
	if err := p.store.QuotaRelease(); err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("could not return the quota unit of an unreported decision")
		return
	}
	metrics.QuotaRemaining.Set(float64(p.store.QuotaRemaining()))
}

// transientRetryDelay returns the backoff before retrying after the given
// (1-based) failed attempt.
func transientRetryDelay(attempt int) time.Duration {
	d := retryBaseDelay
	for i := 1; i < attempt && d < retryMaxDelay; i++ {
		d *= 2
	}
	return min(d, retryMaxDelay)
}

// dropExhausted removes a queued decision that has used up its attempts. If
// that fails, the entry stays and is dropped at a later check.
func (p *workerPool) dropExhausted(job workerJob) {
	ip := job.d.Value
	if err := p.store.RetryDrop(ip); err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("could not remove the dropped decision from the retry queue")
		return
	}
	metrics.DecisionsSkipped.WithLabelValues("retry_exhausted").Inc()
	log.Error().Str("ip", ip).Int("attempts", job.attempts).Msg("giving up after repeated failures -- decision dropped")
}

// scheduleRetry persists job for another attempt after delay, or drops it
// once maxDeliveryAttempts is reached. It returns whether job was queued.
func (p *workerPool) scheduleRetry(job workerJob, delay time.Duration) bool {
	ip := job.d.Value
	if job.attempts >= maxDeliveryAttempts {
		p.dropExhausted(job)
		return false
	}
	retryAt := time.Now().Add(delay)
	if err := p.store.RetryEnqueue(job.retryRecord(), retryAt); err != nil {
		if job.isRetry {
			log.Error().Err(err).Str("ip", ip).Dur("retry_in", retryLease).Msg("failed to update a queued retry -- it keeps the time set before the attempt")
			return false
		}
		log.Error().Err(err).Str("ip", ip).Msg("failed to enqueue retry -- decision lost")
		metrics.DecisionsSkipped.WithLabelValues("retry_enqueue_failed").Inc()
		return false
	}
	log.Warn().Str("ip", ip).Time("retry_at", retryAt).Int("attempts", job.attempts).Msg("queued for retry")
	metrics.RetryQueueEnqueued.Inc()
	return true
}
