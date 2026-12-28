package runner

import (
	"errors"
	"fmt"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	fileutil "github.com/projectdiscovery/utils/file"
)

// validateOptions validates the configuration options passed
func (options *Options) validateOptions() error {
	// Both verbose and silent flags were used
	if options.Verbose && options.Silent {
		return errors.New("both verbose and silent mode specified")
	}

	if options.MassdnsPath != "" {
		gologger.Warning().Msg("-m/-massdns is deprecated and ignored; the native resolver is always used")
	}
	if options.MassDnsCmd != "" {
		gologger.Warning().Msg("-mcmd/-massdns-cmd is deprecated and ignored; the native resolver is always used")
	}
	if options.KeepStderr {
		gologger.Warning().Msg("-retain-stderr is deprecated and ignored; the native resolver is always used")
	}
	if options.BatchSize != DefaultBatchSize {
		gologger.Warning().Msg("-batch-size is deprecated and ignored; the native resolver streams results")
	}

	// Iterative mode recurses from the root servers and needs no resolver list.
	// For the stub-resolver path, a non-empty resolver file is required.
	if !options.Iterative {
		if !fileutil.FileExists(options.ResolversFile) {
			return errors.New("resolver file doesn't exists")
		}
		if blank, err := fileutil.IsEmpty(options.ResolversFile); err == nil {
			if blank {
				return errors.New("empty resolver list specified")
			}
		} else {
			return fmt.Errorf("could not read resolvers: %w", err)
		}
	}

	// Non-positive concurrency values are silently accepted: -wt flows into
	// sizedwaitgroup.New, which treats them as unbounded, and -t reaches the
	// resolver unchecked.
	if options.Threads <= 0 {
		return errors.New("threads must be at least 1")
	}
	if options.WildcardThreads <= 0 {
		return errors.New("wildcard threads must be at least 1")
	}
	if options.Retries < 0 {
		return errors.New("retries cannot be negative")
	}

	switch options.Mode {
	case "bruteforce":
		if options.Wordlist == "" {
			return errors.New("wordlist not specified")
		}
		// issue 806: a wordlist that cannot be opened used to surface only as
		// a logged error deep in the run, and the process still exited 0
		if !fileutil.FileExists(options.Wordlist) {
			return fmt.Errorf("wordlist file doesn't exist: %s", options.Wordlist)
		}
		if len(options.Domains) == 0 {
			return errors.New("domain not specified")
		}
	case "resolve":
		if options.SubdomainsList == "" && !fileutil.HasStdin() {
			return errors.New("specify subdomains to resolve via flag or stdin")
		}
		if options.SubdomainsList != "" && !fileutil.FileExists(options.SubdomainsList) {
			return fmt.Errorf("subdomains list file doesn't exist: %s", options.SubdomainsList)
		}
		// If the optional domain name is not specified, wildcard filtering will be automatically disabled
		if len(options.Domains) == 0 {
			gologger.Print().Msgf("Wildcard filtering will be automatically disabled as no domain name has been provided")
		}
	case "filter":
		// Check if the user just wants to perform wildcard filtering on an existing massdns output file.
		if options.MassdnsRaw == "" {
			return errors.New("no massdns input file specified")
		}
		if !fileutil.FileExists(options.MassdnsRaw) {
			return fmt.Errorf("massdns input file doesn't exist: %s", options.MassdnsRaw)
		}
		if len(options.Domains) == 0 {
			return errors.New("domain not specified")
		}
	default:
		if options.Mode == "" {
			return errors.New("execution mode not specified")
		}
		return fmt.Errorf("invalid execution mode %q (available: bruteforce, resolve, filter)", options.Mode)
	}

	return nil
}

// configureOutput configures the output on the screen
func (options *Options) configureOutput() {
	// If the user desires verbose output, show verbose output
	if options.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	}
	if options.NoColor {
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	}
	if options.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	}
}
