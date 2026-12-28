package massdns

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
)

func newChunkTestInstance(t *testing.T, massdnsPath string) *Instance {
	t.Helper()
	resolver, err := wildcards.NewResolver([]string{"example.com"}, 1, []string{"127.0.0.1:53"})
	if err != nil {
		t.Fatalf("could not create wildcard resolver: %s", err)
	}
	return &Instance{
		options: Options{
			Domains:     []string{"example.com"},
			TempDir:     t.TempDir(),
			MassdnsPath: massdnsPath,
			BatchSize:   10,
			Threads:     1,
		},
		wildcardStore:    wildcards.NewStore(),
		wildcardResolver: resolver,
	}
}

func TestProcessDomainStreamingReportsChunkFailure(t *testing.T) {
	instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))

	wordlist := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(wordlist, []byte("www\n"), 0o600); err != nil {
		t.Fatalf("could not write wordlist: %s", err)
	}
	file, err := os.Open(wordlist)
	if err != nil {
		t.Fatalf("could not open wordlist: %s", err)
	}
	defer func() { _ = file.Close() }()

	err = instance.ProcessDomainStreaming(context.Background(), file)
	if err == nil {
		t.Fatal("expected an error when massdns cannot be executed")
	}
}

func TestProcessSubdomainsStreamingReportsChunkFailure(t *testing.T) {
	instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))

	err := instance.ProcessSubdomainsStreaming(context.Background(), strings.NewReader("www.example.com\n"))
	if err == nil {
		t.Fatal("expected an error when massdns cannot be executed")
	}
}

func TestWriteOutputReportsWriteErrors(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires /dev/full")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skipf("/dev/full is unavailable: %s", err)
	}

	shstore, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("could not create store: %s", err)
	}
	defer shstore.Close()
	if err := shstore.New("192.0.2.1", "example.com"); err != nil {
		t.Fatalf("could not populate store: %s", err)
	}

	instance := &Instance{options: Options{OutputFile: "/dev/full", WildcardsThreads: 1}}
	if err := instance.writeOutput(shstore); err == nil {
		t.Fatal("expected an error when the output file cannot be written")
	}
}

// newPartialFailureInstance returns an instance running a fake massdns that
// resolves every name of a chunk to 192.0.2.1, and fails on chunks
// containing a name starting with "fail".
func newPartialFailureInstance(t *testing.T) *Instance {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake massdns is a shell script")
	}
	script := filepath.Join(t.TempDir(), "massdns")
	content := "#!/bin/sh\n" +
		"chunk=\"${11}\"\n" +
		"if grep -q '^fail' \"$chunk\"; then exit 1; fi\n" +
		"while read -r name; do printf '%s. A 192.0.2.1\\n\\n' \"$name\"; done < \"$chunk\"\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("could not write fake massdns: %s", err)
	}
	instance := newChunkTestInstance(t, script)
	instance.options.BatchSize = 1
	instance.options.WildcardsThreads = 1
	instance.options.OutputFile = filepath.Join(t.TempDir(), "output.txt")
	return instance
}

func requireOutputContains(t *testing.T, instance *Instance, hostname string) {
	t.Helper()
	data, err := os.ReadFile(instance.options.OutputFile)
	if err != nil {
		t.Fatalf("could not read output: %s", err)
	}
	if !strings.Contains(string(data), hostname) {
		t.Fatalf("expected output to contain %q, got %q", hostname, string(data))
	}
}

func TestProcessDomainStreamingWritesResultsWhenChunkFails(t *testing.T) {
	instance := newPartialFailureInstance(t)

	wordlist := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(wordlist, []byte("www\nfail\n"), 0o600); err != nil {
		t.Fatalf("could not write wordlist: %s", err)
	}
	file, err := os.Open(wordlist)
	if err != nil {
		t.Fatalf("could not open wordlist: %s", err)
	}
	defer func() { _ = file.Close() }()

	err = instance.ProcessDomainStreaming(context.Background(), file)
	if err == nil {
		t.Fatal("expected an error when a chunk fails")
	}
	requireOutputContains(t, instance, "www.example.com")
}

func TestProcessSubdomainsStreamingWritesResultsWhenChunkFails(t *testing.T) {
	instance := newPartialFailureInstance(t)

	err := instance.ProcessSubdomainsStreaming(context.Background(), strings.NewReader("www.example.com\nfail.example.com\n"))
	if err == nil {
		t.Fatal("expected an error when a chunk fails")
	}
	requireOutputContains(t, instance, "www.example.com")
}

// newUniqueIPInstance returns an instance whose fake massdns answers every
// name with a different documentation IP, so each hostname is the only one
// stored for its IP and the wildcard pass (counter >= 5) does not dial out.
func newUniqueIPInstance(t *testing.T) *Instance {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake massdns is a shell script")
	}
	script := filepath.Join(t.TempDir(), "massdns")
	content := "#!/bin/sh\n" +
		"chunk=\"${11}\"\n" +
		"n=0\n" +
		"while read -r name; do\n" +
		"  [ -z \"$name\" ] && continue\n" +
		"  n=$((n+1))\n" +
		"  printf '%s. A 198.51.%d.%d\\n\\n' \"$name\" $((n/256)) $((n%256))\n" +
		"done < \"$chunk\"\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("could not write fake massdns: %s", err)
	}
	instance := newChunkTestInstance(t, script)
	instance.options.BatchSize = 1
	instance.options.WildcardsThreads = 1
	instance.options.OutputFile = filepath.Join(t.TempDir(), "output.txt")
	return instance
}

func countOutputLines(t *testing.T, instance *Instance) int {
	t.Helper()
	data, err := os.ReadFile(instance.options.OutputFile)
	if err != nil {
		t.Fatalf("could not read output: %s", err)
	}
	return len(strings.Fields(string(data)))
}

// TestProcessDomainStreamingCountersAreRaceFree runs the bruteforce streaming
// path with a batch size of one, so the batcher goroutine reads the running
// total while the calling goroutine increments it. Reports from the race
// detector fail the test.
func TestProcessDomainStreamingCountersAreRaceFree(t *testing.T) {
	instance := newUniqueIPInstance(t)

	words := make([]string, 0, 50)
	for i := 0; i < 50; i++ {
		words = append(words, fmt.Sprintf("host%d", i))
	}
	wordlist := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(wordlist, []byte(strings.Join(words, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("could not write wordlist: %s", err)
	}
	file, err := os.Open(wordlist)
	if err != nil {
		t.Fatalf("could not open wordlist: %s", err)
	}
	defer func() { _ = file.Close() }()

	if err := instance.ProcessDomainStreaming(context.Background(), file); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if got := countOutputLines(t, instance); got != 50 {
		t.Fatalf("expected 50 hostnames in the output, got %d", got)
	}
}

// TestProcessSubdomainsStreamingCountersAreRaceFree is the resolve-mode twin of
// TestProcessDomainStreamingCountersAreRaceFree.
func TestProcessSubdomainsStreamingCountersAreRaceFree(t *testing.T) {
	instance := newUniqueIPInstance(t)

	subdomains := make([]string, 0, 50)
	for i := 0; i < 50; i++ {
		subdomains = append(subdomains, fmt.Sprintf("host%d.example.com", i))
	}
	reader := strings.NewReader(strings.Join(subdomains, "\n") + "\n")

	if err := instance.ProcessSubdomainsStreaming(context.Background(), reader); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if got := countOutputLines(t, instance); got != 50 {
		t.Fatalf("expected 50 hostnames in the output, got %d", got)
	}
}

// TestFailedChunkRemovesTempFiles checks that a failing massdns run leaves no
// temporary chunk output files behind in TempDir.
func TestFailedChunkRemovesTempFiles(t *testing.T) {
	for _, mode := range []string{"domain", "subdomain"} {
		t.Run(mode, func(t *testing.T) {
			instance := newChunkTestInstance(t, filepath.Join(t.TempDir(), "missing-massdns"))
			instance.options.KeepStderr = true

			var err error
			if mode == "domain" {
				wordlist := filepath.Join(t.TempDir(), "words.txt")
				if writeErr := os.WriteFile(wordlist, []byte("www\n"), 0o600); writeErr != nil {
					t.Fatalf("could not write wordlist: %s", writeErr)
				}
				file, openErr := os.Open(wordlist)
				if openErr != nil {
					t.Fatalf("could not open wordlist: %s", openErr)
				}
				defer func() { _ = file.Close() }()
				err = instance.ProcessDomainStreaming(context.Background(), file)
			} else {
				err = instance.ProcessSubdomainsStreaming(context.Background(), strings.NewReader("www.example.com\n"))
			}
			if err == nil {
				t.Fatal("expected an error when massdns cannot be executed")
			}

			matches, globErr := filepath.Glob(filepath.Join(instance.options.TempDir, "massdns-chunk-*"))
			if globErr != nil {
				t.Fatalf("could not list temp files: %s", globErr)
			}
			if len(matches) != 0 {
				t.Fatalf("expected no massdns temp files after a failed chunk, found %v", matches)
			}
		})
	}
}

// With -auto-domain the wildcard resolver must learn the extracted domains,
// otherwise it skips every host as having no domain.
func TestAutoExtractRootDomainsReachesWildcardResolver(t *testing.T) {
	instance := newChunkTestInstance(t, "")
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("could not create store: %s", err)
	}
	defer st.Close()
	if err := st.Append("192.0.2.1", "www.example.com", "api.example.org"); err != nil {
		t.Fatalf("could not add hosts: %s", err)
	}

	if err := instance.autoExtractRootDomains(st); err != nil {
		t.Fatalf("could not extract root domains: %s", err)
	}

	var domains []string
	instance.wildcardResolver.Domains.Each(func(_ int, domain string) error {
		domains = append(domains, domain)
		return nil
	})
	if want := []string{"example.com", "example.org"}; !slices.Equal(domains, want) {
		t.Fatalf("expected wildcard resolver domains %v, got %v", want, domains)
	}
}

// Padding around a wordlist entry must not end up in the names handed to
// massdns.
func TestProcessDomainStreamingTrimsWordlistLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake massdns is a shell script")
	}
	dir := t.TempDir()
	names := filepath.Join(dir, "names.txt")
	script := filepath.Join(dir, "massdns")
	content := "#!/bin/sh\ncat \"${11}\" >> '" + names + "'\n"
	if err := os.WriteFile(script, []byte(content), 0o700); err != nil {
		t.Fatalf("could not write fake massdns: %s", err)
	}
	wordlist := filepath.Join(dir, "words.txt")
	if err := os.WriteFile(wordlist, []byte("WWW\n  api  \n \n"), 0o600); err != nil {
		t.Fatalf("could not write wordlist: %s", err)
	}
	file, err := os.Open(wordlist)
	if err != nil {
		t.Fatalf("could not open wordlist: %s", err)
	}
	defer func() { _ = file.Close() }()

	if err := newChunkTestInstance(t, script).ProcessDomainStreaming(context.Background(), file); err != nil {
		t.Fatalf("could not process wordlist: %s", err)
	}

	data, err := os.ReadFile(names)
	if err != nil {
		t.Fatalf("could not read names: %s", err)
	}
	if want := "www.example.com\napi.example.com\n"; string(data) != want {
		t.Fatalf("expected names %q, got %q", want, string(data))
	}
}

func TestWriteChunkLinesReportsFlushError(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires /dev/full")
	}
	f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("/dev/full is unavailable: %s", err)
	}
	if err := writeChunkLines(f, []string{"www.example.com"}); err == nil {
		t.Fatal("expected flush error when writing chunk to /dev/full")
	}
}

func TestWriteChunkLinesReportsClosedFileError(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "chunk-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writeChunkLines(f, []string{"www.example.com"}); err == nil {
		t.Fatal("expected error when flushing chunk to closed file")
	}
}
