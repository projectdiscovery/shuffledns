package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A wildcard output file that cannot be written used to be dropped: the run
// exited 0, printed "Finished processing existing output." and left no file.
func TestRunEnumerationReportsUnwritableWildcardOutput(t *testing.T) {
	dir := t.TempDir()
	o := baseValidOptions(t)
	o.Mode = "filter"
	o.MassdnsPath = o.ResolversFile
	o.MassdnsRaw = filepath.Join(dir, "raw.txt")
	require.NoError(t, os.WriteFile(o.MassdnsRaw, []byte("www.example.com. A 192.0.2.1\n"), 0o600))
	o.Domains = []string{"example.com"}
	o.WildcardOutputFile = filepath.Join(dir, "missing", "wildcards.txt")

	r, err := New(o)
	require.NoError(t, err)
	defer r.Close()

	err = r.RunEnumeration()
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Contains(t, err.Error(), o.WildcardOutputFile, "the error must name the file")
	require.NoFileExists(t, o.WildcardOutputFile)
}

// A wildcard output file in a writable place is written, and a run that found no
// wildcards writes it empty instead of failing.
func TestRunEnumerationWritesEmptyWildcardOutput(t *testing.T) {
	dir := t.TempDir()
	o := baseValidOptions(t)
	o.Mode = "filter"
	o.MassdnsPath = o.ResolversFile
	o.MassdnsRaw = filepath.Join(dir, "raw.txt")
	require.NoError(t, os.WriteFile(o.MassdnsRaw, []byte("www.example.com. A 192.0.2.1\n"), 0o600))
	o.Domains = []string{"example.com"}
	o.WildcardOutputFile = filepath.Join(dir, "wildcards.txt")
	o.Output = filepath.Join(dir, "resolved.txt")

	r, err := New(o)
	require.NoError(t, err)
	defer r.Close()

	require.NoError(t, r.RunEnumeration())
	data, err := os.ReadFile(o.WildcardOutputFile)
	require.NoError(t, err, "the wildcard list must exist even when it is empty")
	require.Empty(t, strings.TrimSpace(string(data)))
}
