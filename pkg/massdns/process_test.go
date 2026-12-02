package massdns

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
