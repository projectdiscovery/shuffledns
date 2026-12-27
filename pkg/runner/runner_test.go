package runner

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/shuffledns/internal/simdns"
)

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

			r := &Runner{
				tempDir: t.TempDir(),
				options: &Options{
					Domains:         goflags.StringSlice{"example.com"},
					Output:          filepath.Join(t.TempDir(), "output.txt"),
					Retries:         1,
					Threads:         1,
					WildcardThreads: 1,
				},
			}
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

// newPartialFailureRunner returns a runner for example.com that resolves every
// name against a local simulated resolver and writes to a temp output file.
func newPartialFailureRunner(t *testing.T) *Runner {
	t.Helper()

	battery, err := simdns.Start(1, simdns.Config{HitPercent: 100})
	if err != nil {
		t.Fatalf("could not start simulated resolver: %s", err)
	}
	t.Cleanup(battery.Stop)

	resolvers := filepath.Join(t.TempDir(), "resolvers.txt")
	if err := os.WriteFile(resolvers, []byte(strings.Join(battery.Addrs, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("could not write resolvers: %s", err)
	}

	return &Runner{
		tempDir: t.TempDir(),
		options: &Options{
			Domains:         goflags.StringSlice{"example.com"},
			ResolversFile:   resolvers,
			Output:          filepath.Join(t.TempDir(), "output.txt"),
			Retries:         2,
			Threads:         10,
			WildcardThreads: 1,
		},
	}
}

func requireRunnerOutputContains(t *testing.T, r *Runner, want string) {
	t.Helper()

	data, err := os.ReadFile(r.options.Output)
	if err != nil {
		t.Fatalf("could not read output: %s", err)
	}
	if !strings.Contains(string(data), want) {
		t.Fatalf("expected output to contain %q, got %q", want, string(data))
	}
}
