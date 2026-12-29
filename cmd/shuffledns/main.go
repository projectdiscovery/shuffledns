package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/shuffledns/pkg/runner"
)

// shutdownGrace is how long a run gets after the first signal to kill and reap
// massdns before the process exits.
const shutdownGrace = 5 * time.Second

func main() {
	// Parse the command line flags and read config files
	options := runner.ParseOptions()

	massdnsRunner, err := runner.New(options)
	if err != nil {
		gologger.Fatal().Msgf("Could not create runner: %s\n", err)
	}

	// An interrupt cancels the run, which kills the massdns process it spawned
	// and waits for it: without this, a Ctrl-C or a supervisor's SIGTERM ended
	// this process and left massdns running on its own.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The first signal cancels the run, a second one ends the process at once.
	go func() {
		<-ctx.Done()
		stop()
	}()

	// The run goes in its own goroutine: some steps never look at the context
	// (a read on an idle stdin pipe, parsing, wildcard lookups), so after the
	// first signal it only gets a short time to kill and reap massdns.
	done := make(chan error, 1)
	go func() { done <- massdnsRunner.RunEnumerationWithContext(ctx) }()

	select {
	case err = <-done:
	case <-ctx.Done():
		select {
		case err = <-done:
		case <-time.After(shutdownGrace):
			err = errors.New("interrupted, the run did not stop in time")
		}
	}
	massdnsRunner.Close()
	if err != nil {
		gologger.Fatal().Msgf("Could not run enumeration: %s\n", err)
	}
}
