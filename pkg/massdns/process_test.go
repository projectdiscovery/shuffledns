package massdns

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/shuffledns/pkg/store"
)

func newTestInstance(t *testing.T, options Options) *Instance {
	t.Helper()
	options.TempDir = t.TempDir()
	options.Retries = 1
	options.WildcardsThreads = 8
	instance, err := New(options)
	require.NoError(t, err)
	return instance
}

// With -auto-extract-root-domains the wildcard resolver must learn the
// extracted domains, otherwise it skips every host as having no domain.
func TestAutoExtractRootDomainsReachesWildcardResolver(t *testing.T) {
	instance := newTestInstance(t, Options{AutoExtractRootDomains: true})
	st, err := store.New(t.TempDir())
	require.NoError(t, err)
	defer st.Close()
	require.NoError(t, st.Append("192.0.2.1", "www.example.com", "api.example.org"))

	require.NoError(t, instance.autoExtractRootDomains(st))

	var domains []string
	instance.wildcardResolver.Domains.Each(func(_ int, domain string) error {
		domains = append(domains, domain)
		return nil
	})
	require.ElementsMatch(t, []string{"example.com", "example.org"}, domains)
}

// A wordlist with Windows line endings or padding must not put a carriage
// return or spaces into the permutations handed to massdns.
func TestWordlistLinesAreTrimmed(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "input.log")
	fake := filepath.Join(dir, "massdns")
	require.NoError(t, os.WriteFile(fake, []byte("#!/bin/sh\ncat \"${11}\" >> \""+log+"\"\n"), 0o755))
	wordlist := filepath.Join(dir, "words.txt")
	require.NoError(t, os.WriteFile(wordlist, []byte("WWW\r\n  api  \r\n\r\n"), 0o644))
	file, err := os.Open(wordlist)
	require.NoError(t, err)
	defer func() { _ = file.Close() }()

	instance := newTestInstance(t, Options{Domains: []string{"example.com"}, MassdnsPath: fake, BatchSize: 10, Threads: 1})
	require.NoError(t, instance.ProcessDomainStreaming(context.Background(), file))

	data, err := os.ReadFile(log)
	require.NoError(t, err)
	require.Equal(t, "www.example.com\napi.example.com\n", string(data))
}

// Hosts are counted from the output goroutines; run with -race.
func TestWriteOutputCountsConcurrently(t *testing.T) {
	instance := newTestInstance(t, Options{OutputFile: filepath.Join(t.TempDir(), "out.txt")})
	st, err := store.New(t.TempDir())
	require.NoError(t, err)
	defer st.Close()
	for i := 0; i < 200; i++ {
		host := "h" + strings.Repeat("a", i%7) + string(rune('a'+i%26)) + ".example.com"
		require.NoError(t, st.Append("192.0.2."+string(rune('0'+i%10)), host, host+".x"))
	}
	require.NoError(t, instance.writeOutput(st))
	data, err := os.ReadFile(instance.options.OutputFile)
	require.NoError(t, err)
	require.NotEmpty(t, data)
}
