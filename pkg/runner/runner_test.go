package runner

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/goflags"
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
