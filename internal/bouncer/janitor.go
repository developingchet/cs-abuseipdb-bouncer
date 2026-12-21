package bouncer

import (
	"context"
	"os"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/developingchet/cs-abuseipdb-bouncer/internal/metrics"
	"github.com/developingchet/cs-abuseipdb-bouncer/internal/storage"
)

// retryMaxOverdue is how long a due retry may wait for delivery, for example
// while the bouncer is stopped, before it is too old to report.
const retryMaxOverdue = 24 * time.Hour

// runJanitor runs periodic background maintenance tasks:
//   - Prune expired cooldown entries, handled decisions that have ended, and
//     retry entries due more than 24h ago.
//   - Update the BboltDBSizeBytes gauge (for on-disk stores) and the
//     RetryQueueSize and QuotaRemaining gauges.
//
// It returns when ctx is cancelled.
func runJanitor(ctx context.Context, store storage.Store, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := store.CooldownPrune(); err != nil {
				log.Warn().Err(err).Msg("janitor: cooldown prune failed")
			}
			if err := store.DecisionPrune(); err != nil {
				log.Warn().Err(err).Msg("janitor: handled decision prune failed")
			}
			if err := store.RetryPrune(time.Now().Add(-retryMaxOverdue)); err != nil {
				log.Warn().Err(err).Msg("janitor: retry prune failed")
			}
			if path := store.DBPath(); path != "" {
				if info, err := os.Stat(path); err == nil {
					metrics.BboltDBSizeBytes.Set(float64(info.Size()))
				}
			}
			if count, err := store.RetryCount(); err == nil {
				metrics.RetryQueueSize.Set(float64(count))
			}
			metrics.QuotaRemaining.Set(float64(store.QuotaRemaining()))
		}
	}
}
