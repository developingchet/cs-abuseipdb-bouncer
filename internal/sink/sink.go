package sink

import (
	"context"
	"time"
)

// Report is the payload passed to sinks after filtering.
type Report struct {
	IP         string
	DecisionID int64
	Scenario   string
	Duration   time.Duration
	// ReceivedAt is when the decision was first received, set on a report that
	// is sent later from the retry queue. It is zero for a report sent at once
	// and when the time is not known.
	ReceivedAt time.Time
}

// Sink receives filtered decisions and reports them to an external service.
type Sink interface {
	// Name returns the sink identifier for logging.
	Name() string

	// Report sends a single decision to the external service.
	Report(ctx context.Context, r *Report) error

	// Close performs graceful shutdown.
	Close() error
}
