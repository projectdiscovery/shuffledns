package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/shuffledns/pkg/runner"
)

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

	err = massdnsRunner.RunEnumerationWithContext(ctx)
	massdnsRunner.Close()
	if err != nil {
		gologger.Fatal().Msgf("Could not run enumeration: %s\n", err)
	}
}
