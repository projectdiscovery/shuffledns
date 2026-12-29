package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/shuffledns/pkg/massdns"
	fileutil "github.com/projectdiscovery/utils/file"
)

// Runner is a client for running the enumeration process.
type Runner struct {
	tempDir string
	options *Options
}

// New creates a new client for running enumeration process.
func New(options *Options) (*Runner, error) {
	runner := &Runner{
		options: options,
	}

	// Setup the massdns binary path if none was give.
	// If no valid path found, return an error
	if options.MassdnsPath == "" {
		options.MassdnsPath = runner.findBinary()
		if options.MassdnsPath == "" {
			return nil, errors.New("could not find massdns binary")
		}
		gologger.Debug().Msgf("Discovered massdns binary at %s\n", options.MassdnsPath)
	}

	// Create a temporary directory that will be removed at the end
	// of enumeration process.
	dir, err := os.MkdirTemp(options.Directory, "shuffledns-*")
	if err != nil {
		return nil, err
	}
	runner.tempDir = dir

	return runner, nil
}

// Close releases all the resources and cleans up
func (r *Runner) Close() {
	_ = os.RemoveAll(r.tempDir)
}

// findBinary searches for massdns binary in various pre-defined paths
// only linux and macos paths are supported rn
func (r *Runner) findBinary() string {
	otherCommonLocations := []string{
		"/usr/bin/massdns",
		"/usr/local/bin/massdns",
		"/data/data/com.termux/files/usr/bin/massdns",
	}

	for _, file := range otherCommonLocations {
		if fileutil.FileExists(file) {
			return file
		}
	}

	file, err := exec.LookPath("massdns")
	if err != nil {
		return ""
	}

	return file
}

// RunEnumeration sets up the input layer for giving input to massdns
// binary and runs the actual enumeration. It cannot be interrupted: use
// RunEnumerationWithContext to stop the run, and the massdns it spawned, when a
// caller or a signal says so.
func (r *Runner) RunEnumeration() error {
	return r.RunEnumerationWithContext(context.Background())
}

// RunEnumerationWithContext is RunEnumeration with a context that cancels the
// run. Cancelling it kills the massdns process the run spawned and waits for it,
// so an interrupted run does not leave one behind.
func (r *Runner) RunEnumerationWithContext(ctx context.Context) error {
	switch r.options.Mode {
	case "bruteforce":
		return r.processDomain(ctx)
	case "resolve":
		return r.processSubdomains(ctx)
	case "filter":
		return r.processExistingOutput(ctx)
	}

	// No explicit mode (programmatic callers): infer it from the input flags.
	// Handle only wildcard filtering on existing massdns output
	if r.options.MassdnsRaw != "" {
		return r.processExistingOutput(ctx)
	}

	// Handle a domain to bruteforce with wordlist
	if r.options.Wordlist != "" {
		return r.processDomain(ctx)
	}

	// Handle a list of subdomains to resolve
	if r.options.SubdomainsList != "" || fileutil.HasStdin() {
		return r.processSubdomains(ctx)
	}
	return nil
}

// processDomain processes the bruteforce for a domain using a wordlist
func (r *Runner) processDomain(ctx context.Context) error {
	// Read the input wordlist for bruteforce generation
	inputFile, err := os.Open(r.options.Wordlist)
	if err != nil {
		return fmt.Errorf("could not read bruteforce wordlist (%s): %w", r.options.Wordlist, err)
	}
	defer func() {
		_ = inputFile.Close()
	}()

	gologger.Info().Msgf("Started generating bruteforce permutation with streaming processing\n")

	// Create massdns instance for processing chunks
	massdns, err := massdns.New(massdns.Options{
		Domains:                r.options.Domains,
		AutoExtractRootDomains: r.options.AutoExtractRootDomains,
		Retries:                r.options.Retries,
		MassdnsPath:            r.options.MassdnsPath,
		Threads:                r.options.Threads,
		WildcardsThreads:       r.options.WildcardThreads,
		ResolversFile:          r.options.ResolversFile,
		TrustedResolvers:       r.options.TrustedResolvers,
		TempDir:                r.tempDir,
		OutputFile:             r.options.Output,
		Json:                   r.options.Json,
		MassdnsRaw:             r.options.MassdnsRaw,
		StrictWildcard:         r.options.StrictWildcard,
		WildcardOutputFile:     r.options.WildcardOutputFile,
		MassDnsCmd:             r.options.MassDnsCmd,
		KeepStderr:             r.options.KeepStderr,
		BatchSize:              r.options.BatchSize,
		FilterInternalIPs:      r.options.FilterInternalIPs,
		OnResult:               r.options.OnResult,
		OnWildcardVerdict:      r.options.OnWildcardVerdict,
	})
	if err != nil {
		return fmt.Errorf("could not create massdns client: %w", err)
	}

	// Use streaming processing with batcher
	err = massdns.ProcessDomainStreaming(ctx, inputFile)

	// Save the wildcards collected so far, even if some chunks failed
	if r.options.WildcardOutputFile != "" {
		_ = massdns.DumpWildcardsToFile(r.options.WildcardOutputFile)
	}

	if err != nil {
		return fmt.Errorf("could not process domain with streaming: %w", err)
	}

	gologger.Info().Msgf("Finished resolving.\n")
	return nil
}

// processSubdomain processes the resolving for a list of subdomains
func (r *Runner) processSubdomains(ctx context.Context) error {
	// Create massdns instance for processing chunks
	massdns, err := massdns.New(massdns.Options{
		Domains:                r.options.Domains,
		AutoExtractRootDomains: r.options.AutoExtractRootDomains,
		Retries:                r.options.Retries,
		MassdnsPath:            r.options.MassdnsPath,
		Threads:                r.options.Threads,
		WildcardsThreads:       r.options.WildcardThreads,
		ResolversFile:          r.options.ResolversFile,
		TrustedResolvers:       r.options.TrustedResolvers,
		TempDir:                r.tempDir,
		OutputFile:             r.options.Output,
		Json:                   r.options.Json,
		MassdnsRaw:             r.options.MassdnsRaw,
		StrictWildcard:         r.options.StrictWildcard,
		WildcardOutputFile:     r.options.WildcardOutputFile,
		MassDnsCmd:             r.options.MassDnsCmd,
		KeepStderr:             r.options.KeepStderr,
		BatchSize:              r.options.BatchSize,
		FilterInternalIPs:      r.options.FilterInternalIPs,
		OnResult:               r.options.OnResult,
		OnWildcardVerdict:      r.options.OnWildcardVerdict,
	})
	if err != nil {
		return fmt.Errorf("could not create massdns client: %w", err)
	}

	// Handle stdin or file input
	if fileutil.HasStdin() && r.options.SubdomainsList == "" {
		// Use streaming processing for stdin
		gologger.Info().Msgf("Processing subdomains from stdin with streaming\n")
		err = massdns.ProcessSubdomainsStreaming(ctx, os.Stdin)
		if err != nil {
			err = fmt.Errorf("could not process subdomains with streaming: %w", err)
		}
	} else {
		// Use streaming processing for file
		subdomainFile, openErr := os.Open(r.options.SubdomainsList)
		if openErr != nil {
			return fmt.Errorf("could not open subdomain list (%s): %w", r.options.SubdomainsList, openErr)
		}
		defer func() {
			_ = subdomainFile.Close()
		}()

		gologger.Info().Msgf("Processing subdomains from file with streaming\n")
		err = massdns.ProcessSubdomainsStreaming(ctx, subdomainFile)
		if err != nil {
			err = fmt.Errorf("could not process subdomains with streaming from file: %w", err)
		}
	}

	// Save the wildcards collected so far, even if some chunks failed
	if r.options.WildcardOutputFile != "" {
		_ = massdns.DumpWildcardsToFile(r.options.WildcardOutputFile)
	}

	if err != nil {
		return err
	}

	gologger.Info().Msgf("Finished resolving.\n")
	return nil
}

// processExistingOutput processes existing massdns output for wildcard filtering
func (r *Runner) processExistingOutput(ctx context.Context) error {
	massdns, err := massdns.New(massdns.Options{
		Domains:                r.options.Domains,
		AutoExtractRootDomains: r.options.AutoExtractRootDomains,
		Retries:                r.options.Retries,
		MassdnsPath:            r.options.MassdnsPath,
		Threads:                r.options.Threads,
		WildcardsThreads:       r.options.WildcardThreads,
		ResolversFile:          r.options.ResolversFile,
		TrustedResolvers:       r.options.TrustedResolvers,
		TempDir:                r.tempDir,
		OutputFile:             r.options.Output,
		Json:                   r.options.Json,
		MassdnsRaw:             r.options.MassdnsRaw,
		StrictWildcard:         r.options.StrictWildcard,
		WildcardOutputFile:     r.options.WildcardOutputFile,
		MassDnsCmd:             r.options.MassDnsCmd,
		KeepStderr:             r.options.KeepStderr,
		BatchSize:              r.options.BatchSize,
		FilterInternalIPs:      r.options.FilterInternalIPs,
		OnResult:               r.options.OnResult,
		OnWildcardVerdict:      r.options.OnWildcardVerdict,
	})
	if err != nil {
		return fmt.Errorf("could not create massdns client: %w", err)
	}

	err = massdns.Run(ctx)
	if err != nil {
		return fmt.Errorf("could not process existing massdns output: %w", err)
	}

	if r.options.WildcardOutputFile != "" {
		_ = massdns.DumpWildcardsToFile(r.options.WildcardOutputFile)
	}

	gologger.Info().Msgf("Finished processing existing output.\n")

	return nil
}
