package massdns

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/shuffledns/pkg/parser"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
	"github.com/projectdiscovery/utils/batcher"
	fileutil "github.com/projectdiscovery/utils/file"
	ioutil "github.com/projectdiscovery/utils/io"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/remeh/sizedwaitgroup"
	"github.com/weppos/publicsuffix-go/publicsuffix"
)

// runs massdns binary with the specified options
func (instance *Instance) RunWithContext(ctx context.Context) (stdout, stderr string, took time.Duration, err error) {
	start := time.Now()

	// Create temporary file for massdns output
	stdoutFile, err := os.CreateTemp(instance.options.TempDir, "massdns-stdout-")
	if err != nil {
		return "", "", 0, fmt.Errorf("could not create temp file for massdns output: %w", err)
	}
	defer func() {
		_ = stdoutFile.Close()
	}()

	// Handle stderr based on KeepStderr option
	var stderrFile *os.File
	if instance.options.KeepStderr {
		stderrFile, err = os.CreateTemp(instance.options.TempDir, "massdns-stderr-")
		if err != nil {
			_ = os.Remove(stdoutFile.Name())
			return "", "", 0, fmt.Errorf("could not create temp file for massdns stderr: %w", err)
		}
		defer func() {
			_ = stderrFile.Close()
		}()
	}

	// Run the command on a temp file and wait for the output
	args := []string{"-r", instance.options.ResolversFile, "-o", "Snl", "--retry", "REFUSED", "--retry", "SERVFAIL", "-t", "A", instance.options.InputFile, "-s", strconv.Itoa(instance.options.Threads)}
	if instance.options.MassDnsCmd != "" {
		args = append(args, strings.Fields(instance.options.MassDnsCmd)...)
	}

	cmd := exec.CommandContext(ctx, instance.options.MassdnsPath, args...)
	cmd.Stdout = stdoutFile

	// Set stderr based on KeepStderr option
	if instance.options.KeepStderr {
		cmd.Stderr = stderrFile
	} else {
		// Discard stderr by sending it to /dev/null
		cmd.Stderr = nil
	}

	err = cmd.Run()

	// Return stderr filename only if it was captured
	stderrFilename := ""
	if instance.options.KeepStderr {
		stderrFilename = stderrFile.Name()
	}

	return stdoutFile.Name(), stderrFilename, time.Since(start), err
}

func (instance *Instance) Run(ctx context.Context) error {
	// Process a created list or the massdns input
	inputFile := instance.options.InputFile
	if instance.options.MassdnsRaw != "" {
		inputFile = instance.options.MassdnsRaw
	}

	// Check for blank input file or non-existent input file
	blank, err := fileutil.IsEmpty(inputFile)
	if err != nil {
		return err
	}
	if blank {
		return errors.New("blank input file specified")
	}

	// Check if we need to run massdns
	if instance.options.MassdnsRaw == "" {
		// This case is now handled by the streaming methods in the runner
		// The Run method is only called for raw massdns output processing
		return errors.New("streaming processing should be used for new massdns runs")
	}

	// Create a store for storing ip metadata
	shstore, err := store.New(instance.options.TempDir)
	if err != nil {
		return fmt.Errorf("could not create store: %w", err)
	}
	defer shstore.Close()

	if err := ctx.Err(); err != nil {
		return err
	}

	// parse the input file
	gologger.Info().Msgf("Started parsing massdns input\n")
	now := time.Now()
	err = instance.parseMassDNSOutputFile(instance.options.MassdnsRaw, shstore)
	if err != nil {
		return fmt.Errorf("could not parse massdns input: %w", err)
	}
	gologger.Info().Msgf("Massdns input parsing completed in %s\n", time.Since(now))

	if instance.options.AutoExtractRootDomains {
		gologger.Info().Msgf("Started extracting root domains\n")
		now := time.Now()
		err = instance.autoExtractRootDomains(shstore)
		if err != nil {
			return fmt.Errorf("could not extract root domains: %w", err)
		}
		gologger.Info().Msgf("Root domain extraction completed in %s\n", time.Since(now))
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	// Perform wildcard filtering only if domain name has been specified
	if len(instance.options.Domains) > 0 {
		gologger.Info().Msgf("Started removing wildcards records\n")
		now := time.Now()
		err = instance.filterWildcards(shstore)
		if err != nil {
			return fmt.Errorf("could not filter wildcards: %w", err)
		}
		gologger.Info().Msgf("Wildcard removal completed in %s\n", time.Since(now))
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	gologger.Info().Msgf("Finished enumeration, started writing output\n")

	// Write the final elaborated list out
	now = time.Now()
	err = instance.writeOutput(shstore)
	if err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	gologger.Info().Msgf("Output written in %s\n", time.Since(now))
	return nil
}

// runChunk runs massdns on a specific chunk file
func (instance *Instance) runChunk(ctx context.Context, chunkFile string) (stdout, stderr string, took time.Duration, err error) {
	start := time.Now()

	// Create temporary file for massdns output
	stdoutFile, err := os.CreateTemp(instance.options.TempDir, "massdns-chunk-stdout-")
	if err != nil {
		return "", "", 0, fmt.Errorf("could not create temp file for massdns output: %w", err)
	}
	defer func() {
		_ = stdoutFile.Close()
	}()

	// Handle stderr based on KeepStderr option
	var stderrFile *os.File
	if instance.options.KeepStderr {
		stderrFile, err = os.CreateTemp(instance.options.TempDir, "massdns-chunk-stderr-")
		if err != nil {
			_ = os.Remove(stdoutFile.Name())
			return "", "", 0, fmt.Errorf("could not create temp file for massdns stderr: %w", err)
		}
		defer func() {
			_ = stderrFile.Close()
		}()
	}

	// Run the command on the chunk file
	args := []string{"-r", instance.options.ResolversFile, "-o", "Snl", "--retry", "REFUSED", "--retry", "SERVFAIL", "-t", "A", chunkFile, "-s", strconv.Itoa(instance.options.Threads)}
	if instance.options.MassDnsCmd != "" {
		args = append(args, strings.Fields(instance.options.MassDnsCmd)...)
	}

	cmd := exec.CommandContext(ctx, instance.options.MassdnsPath, args...)
	cmd.Stdout = stdoutFile

	// Set stderr based on KeepStderr option
	if instance.options.KeepStderr {
		cmd.Stderr = stderrFile
	} else {
		// Discard stderr by sending it to /dev/null
		cmd.Stderr = nil
	}

	err = cmd.Run()

	// Return stderr filename only if it was captured
	stderrFilename := ""
	if instance.options.KeepStderr {
		stderrFilename = stderrFile.Name()
	}

	return stdoutFile.Name(), stderrFilename, time.Since(start), err
}

type item struct {
	ip     string
	domain string
}

func (instance *Instance) parseMassDNSOutputFile(tmpFile string, store *store.Store) error {
	flushToDisk := func(ip string, domains []string) error {
		if err := store.Append(ip, domains...); err != nil {
			return fmt.Errorf("could not update record: %w", err)
		}
		return nil
	}

	var flushErr error
	var flushErrMu sync.Mutex

	bulkWriter := batcher.New[item](
		batcher.WithMaxCapacity[item](10000),
		batcher.WithFlushInterval[item](10*time.Second),
		batcher.WithFlushCallback[item](func(items []item) {
			ipMap := make(map[string][]string)
			for _, item := range items {
				ipMap[item.ip] = append(ipMap[item.ip], item.domain)
			}
			for ip, domains := range ipMap {
				if err := flushToDisk(ip, domains); err != nil {
					flushErrMu.Lock()
					if flushErr == nil {
						flushErr = err
					}
					flushErrMu.Unlock()
				}
			}
		}),
	)

	bulkWriter.Run()

	err := parser.ParseFile(tmpFile, func(domain string, ips []string) error {
		for _, ip := range ips {
			// Filter out 0.0.0.0 always, and internal IPs if flag is set
			if instance.shouldFilterIP(ip) {
				continue
			}
			bulkWriter.Append(item{ip: ip, domain: domain})
		}
		return nil
	})

	bulkWriter.Stop()

	bulkWriter.WaitDone()

	if flushErr != nil {
		return flushErr
	}

	if err != nil {
		return fmt.Errorf("could not parse massdns output: %w", err)
	}

	return nil
}

func (instance *Instance) autoExtractRootDomains(store *store.Store) error {
	candidateRootDomains := make(map[string]struct{})
	store.Iterate(func(ip string, hostnames []string, counter int) {
		for _, hostname := range hostnames {
			rootDomain, err := publicsuffix.Domain(hostname)
			if err != nil {
				continue
			}
			candidateRootDomains[rootDomain] = struct{}{}
		}
	})

	// add the existing ones
	for _, domain := range instance.options.Domains {
		candidateRootDomains[domain] = struct{}{}
	}

	instance.options.Domains = make([]string, 0)
	for item := range candidateRootDomains {
		instance.options.Domains = append(instance.options.Domains, item)
	}

	// the wildcard resolver matches hosts against its own copy of the
	// domains, so it has to learn the extracted ones too
	known := make(map[string]struct{})
	instance.wildcardResolver.Domains.Each(func(_ int, domain string) error {
		known[domain] = struct{}{}
		return nil
	})
	for _, domain := range instance.options.Domains {
		if _, ok := known[domain]; !ok {
			instance.wildcardResolver.Domains.Append(domain)
		}
	}

	return nil
}

func (instance *Instance) filterWildcards(st *store.Store) error {
	// Start to work in parallel on wildcards
	wildcardWg := sizedwaitgroup.New(instance.options.WildcardsThreads)

	var allCancelFunc []context.CancelFunc

	st.Iterate(func(ip string, hostnames []string, counter int) {
		ipCtx, ipCancelFunc := context.WithCancel(context.Background())
		allCancelFunc = append(allCancelFunc, ipCancelFunc)
		// We've stumbled upon a wildcard, just ignore it.
		if instance.wildcardStore.Has(ip) {
			return
		}

		// Perform wildcard detection on the ip, if an IP is found in the wildcard
		// we add it to the wildcard map so that further runs don't require such filtering again.
		if counter >= 5 || instance.options.StrictWildcard {
			for _, hostname := range hostnames {
				wildcardWg.Add()
				go func(ctx context.Context, ipCancelFunc context.CancelFunc, IP string, hostname string) {
					defer wildcardWg.Done()

					gologger.Info().Msgf("Started filtering wildcards for %s\n", hostname)

					select {
					case <-ctx.Done():
						return
					default:
					}

					isWildcard, ips := instance.wildcardResolver.LookupHost(hostname, []string{IP})
					if len(ips) > 0 {
						for ip := range ips {
							// we add the single ip to the wildcard list
							if err := instance.wildcardStore.Set(ip); err != nil {
								gologger.Error().Msgf("could not set wildcard ip: %s", err)
							}
							gologger.Info().Msgf("Removing wildcard %s\n", ip)
						}
					}

					if isWildcard {
						// we also mark the original ip as wildcard, since at least once it resolved to this host
						if err := instance.wildcardStore.Set(IP); err != nil {
							gologger.Error().Msgf("could not set wildcard ip: %s", err)
						}
						ipCancelFunc()
						gologger.Info().Msgf("Removed wildcard %s\n", IP)
					}

				}(ipCtx, ipCancelFunc, ip, hostname)
			}
		}
	})

	wildcardWg.Wait()

	for _, cancelFunc := range allCancelFunc {
		cancelFunc()
	}

	// Do a second pass as well and remove all the wildcards
	// from the store that we have found so that everything is covered
	allWildcardIPs := instance.wildcardResolver.GetAllWildcardIPs()
	for ip := range allWildcardIPs {
		_ = st.Delete(ip)
	}
	// drop all wildcard from the store
	return instance.wildcardStore.Iterate(func(k string) error {
		return st.Delete(k)
	})
}

// allWildcardAddresses reports whether every address the resolver returned is a
// known wildcard address. A wildcard domain answers every name under it with the
// same address, so a host that resolved to that address and to nothing else is
// wildcard noise. A host that also has an address of its own is not: one match
// must not hide the host, which is why this asks for all of them.
func allWildcardAddresses(addresses []string, wildcardStore *wildcards.Store) bool {
	if len(addresses) == 0 {
		return false
	}
	for _, ip := range addresses {
		if !wildcardStore.Has(ip) {
			return false
		}
	}
	return true
}

func (instance *Instance) writeOutput(store *store.Store) (retErr error) {
	// Write the unique deduplicated output to the file or stdout
	// depending on what the user has asked.
	var err error
	var output *os.File
	var safeWriter *ioutil.SafeWriter
	var w *bufio.Writer

	if instance.options.OutputFile != "" {
		output, err = os.Create(instance.options.OutputFile)
		if err != nil {
			return fmt.Errorf("could not create massdns output file: %v", err)
		}
		defer func() {
			if closeErr := output.Close(); closeErr != nil && retErr == nil {
				retErr = fmt.Errorf("could not close output file: %w", closeErr)
			}
		}()
		w = bufio.NewWriter(output)
		safeWriter, err = ioutil.NewSafeWriter(w)
		if err != nil {
			return fmt.Errorf("could not create safe writer: %v", err)
		}
	}

	uniqueMap := mapsutil.NewSyncLockMap[string, struct{}]()

	// write count of resolved hosts
	var resolvedCount atomic.Int32
	writeErr := &firstError{}

	// if trusted resolvers are specified verify the results
	var dnsResolver *dnsx.DNSX
	if len(instance.options.TrustedResolvers) > 0 {
		gologger.Info().Msgf("Trusted resolvers specified, verifying results\n")
		options := dnsx.DefaultOptions
		resolvers, err := wildcards.LoadResolversFromFile(instance.options.TrustedResolvers)
		if err != nil {
			return fmt.Errorf("could not load trusted resolvers: %w", err)
		}
		options.BaseResolvers = resolvers
		dnsResolver, err = dnsx.New(options)
		if err != nil {
			return fmt.Errorf("could not create dns resolver: %w", err)
		}
	}

	swg := sizedwaitgroup.New(instance.options.WildcardsThreads)

	store.Iterate(func(ip string, hostnames []string, counter int) {
		for _, hostname := range hostnames {
			// Skip if we already printed this subdomain once
			if uniqueMap.Has(hostname) {
				continue
			}
			_ = uniqueMap.Set(hostname, struct{}{})

			swg.Add()
			go func(hostname string) {
				defer swg.Done()

				if dnsResolver != nil {
					if resp, err := dnsResolver.QueryOne(hostname); err != nil || len(resp.A) == 0 {
						gologger.Info().Msgf("not resolved with trusted resolver - skipping: %s", hostname)
						return
					} else {
						// Perform a last check on wildcard addresses in case some hosts
						// sneaked in due to bad resolvers. Only a host whose every
						// address is a wildcard one is noise: a host that also has an
						// address of its own is a real result, and dropping it because
						// one of its addresses matched hid it completely.
						if allWildcardAddresses(resp.A, instance.wildcardStore) {
							gologger.Info().Msgf("resolved with trusted resolver but is a wildcard - skipping: %s", hostname)
							return
						}

						gologger.Info().Msgf("resolved with trusted resolver: %s", hostname)

						if instance.options.OnResult != nil {
							instance.options.OnResult(resp)
						}
					}
				}

				var buffer strings.Builder

				if instance.options.Json {
					hostnameJson, err := json.Marshal(map[string]interface{}{"hostname": hostname})
					if err != nil {
						gologger.Error().Msgf("could not marshal output as json: %v", err)
					}

					buffer.WriteString(string(hostnameJson))
					buffer.WriteString("\n")
				} else {
					buffer.WriteString(hostname)
					buffer.WriteString("\n")
				}

				data := buffer.String()

				if output != nil {
					if _, err := safeWriter.Write([]byte(data)); err != nil {
						writeErr.set(err)
					}
				}
				gologger.Silent().Msgf("%s", data)
				resolvedCount.Add(1)
			}(hostname)
		}
	})

	swg.Wait()

	gologger.Info().Msgf("Total resolved: %d\n", resolvedCount.Load())

	if err := writeErr.get(); err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	if output != nil {
		if err := w.Flush(); err != nil {
			return fmt.Errorf("could not flush output file: %w", err)
		}
	}
	return nil
}

// ProcessDomainStreaming processes domain bruteforce using streaming with batcher
// firstError keeps the first error reported from the batcher callback,
// which runs outside the calling goroutine.
type firstError struct {
	mu  sync.Mutex
	err error
}

func (f *firstError) set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		f.err = err
	}
}

func (f *firstError) get() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

func writeChunkLines(chunkFile *os.File, lines []string) error {
	writer := bufio.NewWriter(chunkFile)
	for _, line := range lines {
		if _, err := writer.WriteString(line + "\n"); err != nil {
			_ = chunkFile.Close()
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		_ = chunkFile.Close()
		return err
	}
	return chunkFile.Close()
}

func (instance *Instance) ProcessDomainStreaming(ctx context.Context, wordlistFile *os.File) error {
	// Create a store for storing ip metadata
	shstore, err := store.New(instance.options.TempDir)
	if err != nil {
		return fmt.Errorf("could not create store: %w", err)
	}
	defer shstore.Close()

	// Create batcher for streaming permutations
	chunkNum := 0
	// read by the flush callback on the batcher goroutine, written below
	permutationCount := atomic.Int64{}
	chunkErr := &firstError{}

	bulkWriter := batcher.New[string](
		batcher.WithMaxCapacity[string](instance.options.BatchSize),
		batcher.WithFlushInterval[string](10*time.Second),
		batcher.WithFlushCallback[string](func(permutations []string) {
			chunkNum++
			if len(permutations) == 0 {
				return
			}
			// a cancelled run spawns no more massdns
			if err := ctx.Err(); err != nil {
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				return
			}

			gologger.Info().Msgf("Processing chunk %d (%d permutations, total: %d)\n",
				chunkNum, len(permutations), permutationCount.Load())

			// Create temporary chunk file
			chunkFile, err := os.CreateTemp(instance.options.TempDir, fmt.Sprintf("chunk-%d-", chunkNum))
			if err != nil {
				gologger.Error().Msgf("Could not create chunk file: %s\n", err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				return
			}

			// Write permutations to chunk file
			if err := writeChunkLines(chunkFile, permutations); err != nil {
				gologger.Error().Msgf("Could not write to chunk file: %s\n", err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				_ = os.Remove(chunkFile.Name())
				return
			}

			// Run massdns on this chunk
			chunkStart := time.Now()
			stdoutFile, stderrFile, took, err := instance.runChunk(ctx, chunkFile.Name())
			if err != nil {
				gologger.Error().Msgf("Could not execute massdns on chunk %d: %s\n", chunkNum, err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				_ = os.Remove(chunkFile.Name())
				_ = os.Remove(stdoutFile)
				if stderrFile != "" {
					_ = os.Remove(stderrFile)
				}
				return
			}

			gologger.Info().Msgf("Chunk %d massdns execution took %s\n", chunkNum, took)

			// Parse the chunk output immediately
			parseStart := time.Now()
			err = instance.parseMassDNSOutputFile(stdoutFile, shstore)
			if err != nil {
				gologger.Error().Msgf("Could not parse massdns output for chunk %d: %s\n", chunkNum, err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				_ = os.Remove(chunkFile.Name())
				_ = os.Remove(stdoutFile)
				if stderrFile != "" {
					_ = os.Remove(stderrFile)
				}
				return
			}

			gologger.Info().Msgf("Chunk %d parsing completed in %s\n", chunkNum, time.Since(parseStart))

			// Clean up chunk files immediately
			_ = os.Remove(chunkFile.Name())
			_ = os.Remove(stdoutFile)
			if stderrFile != "" {
				_ = os.Remove(stderrFile)
			}

			gologger.Info().Msgf("Chunk %d completed in %s\n", chunkNum, time.Since(chunkStart))
		}),
	)

	bulkWriter.Run()

	// Read wordlist and generate permutations on-the-fly
	scanner := bufio.NewScanner(wordlistFile)
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		// RFC4343 - case insensitive domain
		text := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if text == "" {
			continue
		}

		// Generate permutations for each domain
		for _, domain := range instance.options.Domains {
			permutation := text + "." + domain
			bulkWriter.Append(permutation)
			permutationCount.Add(1)
		}
	}

	// Stop the batcher and wait for completion
	bulkWriter.Stop()
	bulkWriter.WaitDone()

	// a cancelled run stops here, before the wildcard and output steps
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("run cancelled: %w", err)
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading wordlist: %w", err)
	}

	gologger.Info().Msgf("Total permutations generated: %d\n", permutationCount.Load())

	// Perform post-processing steps
	if instance.options.AutoExtractRootDomains {
		gologger.Info().Msgf("Started extracting root domains\n")
		now := time.Now()
		err = instance.autoExtractRootDomains(shstore)
		if err != nil {
			return fmt.Errorf("could not extract root domains: %w", err)
		}
		gologger.Info().Msgf("Root domain extraction completed in %s\n", time.Since(now))
	}

	// Perform wildcard filtering only if domain name has been specified
	if len(instance.options.Domains) > 0 {
		gologger.Info().Msgf("Started removing wildcards records\n")
		now := time.Now()
		err = instance.filterWildcards(shstore)
		if err != nil {
			return fmt.Errorf("could not filter wildcards: %w", err)
		}
		gologger.Info().Msgf("Wildcard removal completed in %s\n", time.Since(now))
	}

	gologger.Info().Msgf("Finished enumeration, started writing output\n")

	// Write the final elaborated list out
	now := time.Now()
	err = instance.writeOutput(shstore)
	if err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	gologger.Info().Msgf("Output written in %s\n", time.Since(now))

	if err := chunkErr.get(); err != nil {
		return fmt.Errorf("could not process all chunks: %w", err)
	}

	return nil
}

// ProcessSubdomainsStreaming processes subdomain list using streaming with batcher
func (instance *Instance) ProcessSubdomainsStreaming(ctx context.Context, subdomainReader io.Reader) error {
	// Create a store for storing ip metadata
	shstore, err := store.New(instance.options.TempDir)
	if err != nil {
		return fmt.Errorf("could not create store: %w", err)
	}
	defer shstore.Close()

	// Create batcher for streaming subdomains
	chunkNum := 0
	// read by the flush callback on the batcher goroutine, written below
	subdomainCount := atomic.Int64{}
	chunkErr := &firstError{}

	bulkWriter := batcher.New[string](
		batcher.WithMaxCapacity[string](instance.options.BatchSize),
		batcher.WithFlushInterval[string](10*time.Second),
		batcher.WithFlushCallback[string](func(subdomains []string) {
			chunkNum++
			if len(subdomains) == 0 {
				return
			}
			// a cancelled run spawns no more massdns
			if err := ctx.Err(); err != nil {
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				return
			}

			gologger.Info().Msgf("Processing chunk %d (%d subdomains, total: %d)\n",
				chunkNum, len(subdomains), subdomainCount.Load())

			// Create temporary chunk file
			chunkFile, err := os.CreateTemp(instance.options.TempDir, fmt.Sprintf("chunk-%d-", chunkNum))
			if err != nil {
				gologger.Error().Msgf("Could not create chunk file: %s\n", err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				return
			}

			// Write subdomains to chunk file
			if err := writeChunkLines(chunkFile, subdomains); err != nil {
				gologger.Error().Msgf("Could not write to chunk file: %s\n", err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				_ = os.Remove(chunkFile.Name())
				return
			}

			// Run massdns on this chunk
			chunkStart := time.Now()
			stdoutFile, stderrFile, took, err := instance.runChunk(ctx, chunkFile.Name())
			if err != nil {
				gologger.Error().Msgf("Could not execute massdns on chunk %d: %s\n", chunkNum, err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				_ = os.Remove(chunkFile.Name())
				_ = os.Remove(stdoutFile)
				if stderrFile != "" {
					_ = os.Remove(stderrFile)
				}
				return
			}

			gologger.Info().Msgf("Chunk %d massdns execution took %s\n", chunkNum, took)

			// Parse the chunk output immediately
			parseStart := time.Now()
			err = instance.parseMassDNSOutputFile(stdoutFile, shstore)
			if err != nil {
				gologger.Error().Msgf("Could not parse massdns output for chunk %d: %s\n", chunkNum, err)
				chunkErr.set(fmt.Errorf("chunk %d: %w", chunkNum, err))
				_ = os.Remove(chunkFile.Name())
				_ = os.Remove(stdoutFile)
				if stderrFile != "" {
					_ = os.Remove(stderrFile)
				}
				return
			}

			gologger.Info().Msgf("Chunk %d parsing completed in %s\n", chunkNum, time.Since(parseStart))

			// Clean up chunk files immediately
			_ = os.Remove(chunkFile.Name())
			_ = os.Remove(stdoutFile)
			if stderrFile != "" {
				_ = os.Remove(stderrFile)
			}

			gologger.Info().Msgf("Chunk %d completed in %s\n", chunkNum, time.Since(chunkStart))
		}),
	)

	bulkWriter.Run()

	// Read subdomains and stream them to batcher
	scanner := bufio.NewScanner(subdomainReader)
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		// RFC4343 - case insensitive domain
		subdomain := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if subdomain == "" {
			continue
		}

		bulkWriter.Append(subdomain)
		subdomainCount.Add(1)
	}

	// Stop the batcher and wait for completion
	bulkWriter.Stop()
	bulkWriter.WaitDone()

	// a cancelled run stops here, before the wildcard and output steps
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("run cancelled: %w", err)
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading subdomains: %w", err)
	}

	gologger.Info().Msgf("Total subdomains processed: %d\n", subdomainCount.Load())

	// Perform post-processing steps
	if instance.options.AutoExtractRootDomains {
		gologger.Info().Msgf("Started extracting root domains\n")
		now := time.Now()
		err = instance.autoExtractRootDomains(shstore)
		if err != nil {
			return fmt.Errorf("could not extract root domains: %w", err)
		}
		gologger.Info().Msgf("Root domain extraction completed in %s\n", time.Since(now))
	}

	// Perform wildcard filtering only if domain name has been specified
	if len(instance.options.Domains) > 0 {
		gologger.Info().Msgf("Started removing wildcards records\n")
		now := time.Now()
		err = instance.filterWildcards(shstore)
		if err != nil {
			return fmt.Errorf("could not filter wildcards: %w", err)
		}
		gologger.Info().Msgf("Wildcard removal completed in %s\n", time.Since(now))
	}

	gologger.Info().Msgf("Finished enumeration, started writing output\n")

	// Write the final elaborated list out
	now := time.Now()
	err = instance.writeOutput(shstore)
	if err != nil {
		return fmt.Errorf("could not write output: %w", err)
	}
	gologger.Info().Msgf("Output written in %s\n", time.Since(now))

	if err := chunkErr.get(); err != nil {
		return fmt.Errorf("could not process all chunks: %w", err)
	}

	return nil
}
