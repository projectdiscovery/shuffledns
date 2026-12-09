package massdns

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/stretchr/testify/require"
)

// A store write failure during output parsing used to call gologger.Fatal
// inside the batch callback, killing the process mid-run and skipping
// cleanup. parseMassDNSOutputFile must return the error instead.
func TestParseMassDNSOutputFileReturnsStoreErrors(t *testing.T) {
	shstore, err := store.New(t.TempDir())
	require.NoError(t, err)

	out := filepath.Join(t.TempDir(), "massdns.txt")
	require.NoError(t, os.WriteFile(out, []byte("example.com. A 1.2.3.4\n\n"), 0o600))

	// a closed store fails every write
	shstore.Close()

	err = (&Instance{}).parseMassDNSOutputFile(out, shstore)
	require.Error(t, err)
	require.Contains(t, err.Error(), "could not update record")
}
