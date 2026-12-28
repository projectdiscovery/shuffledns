package resolve

import (
	"context"
	"time"
)

// limiter is a simple token-bucket rate limiter that refills at a fixed QPS.
// take() blocks until a token is available. It is intentionally lightweight to
// avoid a hard dependency while keeping outbound query rate bounded.
type limiter struct {
	tokens chan struct{}
	qps    int
	stopCh chan struct{}
}

func newLimiter(qps int) *limiter {
	if qps <= 0 {
		return nil
	}
	// burst capacity of one second worth of tokens, capped for memory sanity
	burst := qps
	if burst > 100000 {
		burst = 100000
	}
	return &limiter{
		tokens: make(chan struct{}, burst),
		qps:    qps,
		stopCh: make(chan struct{}),
	}
}

func (l *limiter) start(ctx context.Context) {
	// refill about 100 times a second to smooth out bursts; derive the tick
	// from qps so the rate isn't rounded down to a multiple of 100
	perTick := max(1, l.qps/100)
	interval := time.Second * time.Duration(perTick) / time.Duration(l.qps)
	if interval <= 0 {
		interval = time.Millisecond
	}

	go func() {
		defer close(l.tokens) // unblock take() once refilling stops
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-l.stopCh:
				return
			case <-ticker.C:
				for i := 0; i < perTick; i++ {
					select {
					case l.tokens <- struct{}{}:
					default:
						// bucket full
					}
				}
			}
		}
	}()
}

func (l *limiter) take() {
	<-l.tokens
}

func (l *limiter) stop() {
	select {
	case <-l.stopCh:
	default:
		close(l.stopCh)
	}
}
