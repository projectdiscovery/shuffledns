package runner

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
)

// newPartialFailureRunner returns a runner using a fake massdns that resolves
// every name of a chunk to 192.0.2.1, and fails on chunks containing a name
// starting with "fail".
func newPartialFailureRunner(t *testing.T) *Runner {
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
	return &Runner{
		tempDir: t.TempDir(),
		options: &Options{
			Domains:         goflags.StringSlice{"example.com"},
			MassdnsPath:     script,
			Output:          filepath.Join(t.TempDir(), "output.txt"),
			Retries:         1,
			Threads:         1,
			WildcardThreads: 1,
			BatchSize:       1,
		},
	}
}

func requireRunnerOutputContains(t *testing.T, r *Runner, hostname string) {
	t.Helper()
	data, err := os.ReadFile(r.options.Output)
	if err != nil {
		t.Fatalf("could not read output: %s", err)
	}
	if !strings.Contains(string(data), hostname) {
		t.Fatalf("expected output to contain %q, got %q", hostname, string(data))
	}
}

func TestRunEnumerationDomainReportsChunkFailure(t *testing.T) {
	r := newPartialFailureRunner(t)
	r.options.Wordlist = filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(r.options.Wordlist, []byte("www\nfail\n"), 0o600); err != nil {
		t.Fatalf("could not write wordlist: %s", err)
	}

	if err := r.RunEnumeration(); err == nil {
		t.Fatal("expected an error when a chunk fails")
	}
	requireRunnerOutputContains(t, r, "www.example.com")
}

func TestRunEnumerationSubdomainsReportsChunkFailure(t *testing.T) {
	r := newPartialFailureRunner(t)
	r.options.SubdomainsList = filepath.Join(t.TempDir(), "subdomains.txt")
	if err := os.WriteFile(r.options.SubdomainsList, []byte("www.example.com\nfail.example.com\n"), 0o600); err != nil {
		t.Fatalf("could not write subdomain list: %s", err)
	}

	if err := r.RunEnumeration(); err == nil {
		t.Fatal("expected an error when a chunk fails")
	}
	requireRunnerOutputContains(t, r, "www.example.com")
}

func writeTestFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "input.txt")

	err := os.WriteFile(path, []byte(content), 0o600)
	if err != nil {
		t.Fatalf("could not write input: %s", err)
	}

	return path
}

func TestRunEnumerationReportsUnreadableInput(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "missing.txt")
	wordlist := writeTestFile(t, "www\n")
	subdomains := writeTestFile(t, "www.example.com\n")
	rawOutput := writeTestFile(t, "www.example.com. A 192.0.2.1\n\n")

	tests := []struct {
		name  string
		setup func(o *Options)
	}{
		{"wordlist", func(o *Options) { o.Wordlist = missing }},
		{"wordlist with unreadable trusted resolvers", func(o *Options) {
			o.Wordlist = wordlist
			o.TrustedResolvers = missing
		}},
		{"subdomain list", func(o *Options) { o.SubdomainsList = missing }},
		{"subdomain list with unreadable trusted resolvers", func(o *Options) {
			o.SubdomainsList = subdomains
			o.TrustedResolvers = missing
		}},
		{"raw input", func(o *Options) { o.MassdnsRaw = missing }},
		{"raw input with unreadable trusted resolvers", func(o *Options) {
			o.MassdnsRaw = rawOutput
			o.TrustedResolvers = missing
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newPartialFailureRunner(t)
			tt.setup(r.options)

			err := r.RunEnumeration()
			if !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("expected an error wrapping fs.ErrNotExist, got %v", err)
			}
		})
	}
}

func TestRunEnumerationHonorsExplicitMode(t *testing.T) {
	t.Run("resolve ignores a leftover wordlist", func(t *testing.T) {
		r := newPartialFailureRunner(t)
		r.options.Mode = "resolve"
		r.options.Wordlist = filepath.Join(t.TempDir(), "missing-words.txt")
		r.options.SubdomainsList = filepath.Join(t.TempDir(), "subdomains.txt")
		if err := os.WriteFile(r.options.SubdomainsList, []byte("www.example.com\n"), 0o600); err != nil {
			t.Fatalf("could not write subdomains: %s", err)
		}

		if err := r.RunEnumeration(); err != nil {
			t.Fatalf("resolve mode used the wordlist: %s", err)
		}
		requireRunnerOutputContains(t, r, "www.example.com")
	})

	t.Run("bruteforce ignores leftover raw input", func(t *testing.T) {
		r := newPartialFailureRunner(t)
		r.options.Mode = "bruteforce"
		r.options.MassdnsRaw = filepath.Join(t.TempDir(), "missing-raw.txt")
		r.options.Wordlist = filepath.Join(t.TempDir(), "words.txt")
		if err := os.WriteFile(r.options.Wordlist, []byte("www\n"), 0o600); err != nil {
			t.Fatalf("could not write wordlist: %s", err)
		}

		if err := r.RunEnumeration(); err != nil {
			t.Fatalf("bruteforce mode used the raw input: %s", err)
		}
		requireRunnerOutputContains(t, r, "www.example.com")
	})
}
