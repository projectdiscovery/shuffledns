package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Run errors used to be logged and swallowed, so a bruteforce whose massdns
// exec fails still exited 0 with no results. RunEnumeration must return the
// error so main can exit non-zero.
func TestRunEnumerationReturnsRunErrors(t *testing.T) {
	dir := t.TempDir()
	resolvers := filepath.Join(dir, "resolvers.txt")
	require.NoError(t, os.WriteFile(resolvers, []byte("8.8.8.8\n"), 0o600))
	wordlist := filepath.Join(dir, "words.txt")
	require.NoError(t, os.WriteFile(wordlist, []byte("www\n"), 0o600))
	// an existing but non-executable massdns path passes validation and fails
	// at exec time
	fake := filepath.Join(dir, "fakemassdns")
	require.NoError(t, os.WriteFile(fake, []byte("not a binary\n"), 0o644))

	r, err := New(&Options{
		ResolversFile:   resolvers,
		Mode:            "bruteforce",
		Wordlist:        wordlist,
		Domains:         []string{"example.com"},
		MassdnsPath:     fake,
		Threads:         100,
		Retries:         1,
		WildcardThreads: 10,
		BatchSize:       100,
	})
	require.NoError(t, err)
	t.Cleanup(r.Close)

	err = r.RunEnumeration()
	require.Error(t, err)
}
