package iterative

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

type blockingExchanger struct {
	started chan struct{}
	closed  atomic.Int32
}

func (b *blockingExchanger) exchange(ctx context.Context, _ netip.AddrPort, _ *dns.Msg) (*dns.Msg, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (b *blockingExchanger) close() { b.closed.Add(1) }

func TestIterativeStreamCancelLeavesNameUnreported(t *testing.T) {
	r, err := New(Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	ex := &blockingExchanger{started: make(chan struct{}, 1)}
	r.newExchanger = func() (exchanger, error) { return ex, nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	names := make(chan string, 1)
	names <- "www.example.com"
	close(names)

	var errs atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- r.ResolveStream(ctx, names, StreamConfig{
			OnError: func(string, error) { errs.Add(1) },
		})
	}()
	<-ex.started
	cancel()
	if err := <-done; err != nil && err != context.Canceled {
		t.Fatalf("ResolveStream: %v", err)
	}
	if n := errs.Load(); n != 0 {
		t.Fatalf("cancelled name reported via OnError %d times", n)
	}
}
