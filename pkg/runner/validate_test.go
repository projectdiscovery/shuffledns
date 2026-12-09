package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func baseValidOptions(t *testing.T) *Options {
	t.Helper()
	resolvers := filepath.Join(t.TempDir(), "resolvers.txt")
	require.NoError(t, os.WriteFile(resolvers, []byte("8.8.8.8\n"), 0o600))
	return &Options{
		ResolversFile:   resolvers,
		Mode:            "bruteforce",
		Wordlist:        "words.txt",
		Domains:         []string{"example.com"},
		Threads:         100,
		Retries:         5,
		WildcardThreads: 250,
		BatchSize:       500000,
	}
}

// An explicit -m path that does not exist must fail at startup. Without the
// check the exec error is swallowed downstream and the run exits 0 with no
// output, looking like "no subdomains found".
func TestValidateMassdnsPath(t *testing.T) {
	o := baseValidOptions(t)
	o.MassdnsPath = filepath.Join(t.TempDir(), "no-such-binary")
	require.Error(t, o.validateOptions())

	o = baseValidOptions(t)
	o.MassdnsPath = ""
	require.NoError(t, o.validateOptions(), "empty path triggers the search, it is valid")

	o = baseValidOptions(t)
	o.MassdnsPath = o.ResolversFile // any existing file passes the existence check
	require.NoError(t, o.validateOptions())
}

// Negative concurrency counts are silently accepted: -wt flows into
// sizedwaitgroup.New, which treats non-positive limits as unbounded, and
// -t/-batch-size reach massdns and the batcher unchecked.
func TestValidateNumericFlags(t *testing.T) {
	for name, mutate := range map[string]func(*Options){
		"negative threads":          func(o *Options) { o.Threads = -5 },
		"zero threads":              func(o *Options) { o.Threads = 0 },
		"negative wildcard threads": func(o *Options) { o.WildcardThreads = -10 },
		"zero wildcard threads":     func(o *Options) { o.WildcardThreads = 0 },
		"negative batch size":       func(o *Options) { o.BatchSize = -5 },
		"zero batch size":           func(o *Options) { o.BatchSize = 0 },
		"negative retries":          func(o *Options) { o.Retries = -1 },
	} {
		o := baseValidOptions(t)
		mutate(o)
		require.Error(t, o.validateOptions(), name)
	}

	o := baseValidOptions(t)
	o.Retries = 0
	require.NoError(t, o.validateOptions(), "0 retries is valid")
}

// An invalid -mode value used to read "execution mode not specified", which
// sends the user hunting for a flag they already passed.
func TestValidateModeMessage(t *testing.T) {
	o := baseValidOptions(t)
	o.Mode = ""
	require.ErrorContains(t, o.validateOptions(), "not specified")

	o = baseValidOptions(t)
	o.Mode = "bogus"
	err := o.validateOptions()
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid")
	require.Contains(t, err.Error(), "bogus")

	o = baseValidOptions(t)
	o.Mode = "resolve"
	o.Wordlist = ""
	o.SubdomainsList = "subs.txt"
	require.NoError(t, o.validateOptions())
}
