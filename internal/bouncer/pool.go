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
)

// workerJob is one report to send.
type workerJob struct {
	d *decision.Decision // the decision the report describes
	// others holds further new decisions for the same address, which the
	// report covers too.
	others  []*decision.Decision
	isRetry bool
	// attempts is the number of delivery attempts already made for d
	// (0 for a fresh decision, RetryRecord.Attempts for a retry).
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
	// yet. Their entries are still in the store, and still due.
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
	}

	r := &sink.Report{
		IP:       d.Value,
		Scenario: d.Scenario,
	}

	reported := false
	var retryDelay time.Duration
	for _, s := range p.sinks {
		ok, delay := p.reportTo(ctx, s, r, job.attempts+1)
		reported = reported || ok
		retryDelay = max(retryDelay, delay)
	}

	if retryDelay == 0 {
		p.endRetry(d.Value)
	}
	if retryDelay == 0 || p.scheduleRetry(job, retryDelay) {
		p.markHandled(job)
	}

	if reported {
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

// admitRetry decides whether a queued decision is sent now. The cooldown was
// set on the first attempt and is not checked again. The quota unit counts for
// the day it was charged on, so a retry on a later day needs another one.
func (p *workerPool) admitRetry(job *workerJob) bool {
	ip := job.d.Value
	now := time.Now()
	if !p.store.RetryDue(ip, now) {
		// A newer decision for the IP was reported or queued in the meantime.
		return false
	}
	today := storage.QuotaDate(now)
	if job.chargedOn == today {
		return true
	}
	ok, err := p.store.QuotaConsume()
	if err != nil {
		log.Warn().Err(err).Str("ip", ip).Msg("could not charge a retry to today's quota; it stays queued")
		return false
	}
	if !ok {
		p.postponeRetry(*job, nextQuotaDay(now))
		return false
	}
	job.chargedOn = today
	metrics.QuotaRemaining.Set(float64(p.store.QuotaRemaining()))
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

// endRetry removes the queue entry for ip once a report for it needs no
// further attempt. For a fresh decision that is an entry an earlier decision
// left behind, which would only send a second report.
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

// reportTo sends r to one sink and classifies the outcome. It returns whether
// the report was accepted and, when it should be retried, the delay before
// the next attempt (0 = do not retry).
func (p *workerPool) reportTo(ctx context.Context, s sink.Sink, r *sink.Report, attempt int) (bool, time.Duration) {
	err := s.Report(ctx, r)
	var rl sink.ErrRateLimit
	var perm sink.ErrPermanent

	switch {
	case err == nil:
		p.health.recordSinkOK()
		metrics.LastReportSuccess.SetToCurrentTime()
		log.Info().Str("ip", r.IP).Str("sink", s.Name()).Msg("reported")
		return true, 0

	case errors.Is(err, sink.ErrDuplicate):
		p.health.recordSinkOK()
		metrics.DecisionsSkipped.WithLabelValues("duplicate").Inc()
		log.Debug().Str("ip", r.IP).Str("sink", s.Name()).Msg("already reported within the upstream dedup window")
		return false, 0

	case errors.Is(err, sink.ErrWhitelisted):
		p.health.recordSinkOK()
		metrics.DecisionsSkipped.WithLabelValues("abuseipdb_whitelisted").Inc()
		log.Info().Str("ip", r.IP).Str("sink", s.Name()).Msg("skipped: whitelisted by AbuseIPDB")
		p.releaseQuota(r.IP)
		return false, 0

	case errors.As(err, &rl):
		p.health.recordSinkOK()
		return false, max(rl.RetryAfter, time.Second)

	case errors.As(err, &perm):
		p.health.recordSinkOK()
		metrics.DecisionsSkipped.WithLabelValues("rejected").Inc()
		log.Error().Err(err).Str("sink", s.Name()).Str("ip", r.IP).Msg("report rejected -- dropped")
		return false, 0

	case ctx.Err() != nil:
		// Shutting down: keep the decision for the next start.
		log.Warn().Err(err).Str("sink", s.Name()).Str("ip", r.IP).Msg("report interrupted by shutdown")
		return false, shutdownRetryDelay

	default:
		p.health.recordSinkFailure()
		log.Error().Err(err).Str("sink", s.Name()).Str("ip", r.IP).Msg("report failed")
		return false, transientRetryDelay(attempt)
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

// scheduleRetry persists job for another attempt after delay, or drops it
// once maxDeliveryAttempts is reached. It returns whether job was queued.
func (p *workerPool) scheduleRetry(job workerJob, delay time.Duration) bool {
	ip := job.d.Value
	job.attempts++
	if job.attempts >= maxDeliveryAttempts {
		metrics.DecisionsSkipped.WithLabelValues("retry_exhausted").Inc()
		log.Error().Str("ip", ip).Int("attempts", job.attempts).Msg("giving up after repeated failures -- decision dropped")
		if err := p.store.RetryDrop(ip); err != nil {
			log.Warn().Err(err).Str("ip", ip).Msg("could not remove the dropped decision from the retry queue")
		}
		return false
	}
	retryAt := time.Now().Add(delay)
	if err := p.store.RetryEnqueue(job.retryRecord(), retryAt); err != nil {
		if job.isRetry {
			log.Error().Err(err).Str("ip", ip).Msg("failed to update a queued retry -- it is sent again at the next check")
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
