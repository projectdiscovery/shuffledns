package massdns

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/shuffledns/internal/simdns"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/stretchr/testify/require"
)

func TestResolverHost(t *testing.T) {
	require.Equal(t, "8.8.8.8", resolverHost("8.8.8.8:53"))
	require.Equal(t, "8.8.8.8", resolverHost("8.8.8.8"))
	require.Equal(t, "2001:db8::1", resolverHost("[2001:db8::1]:53"))
	require.Equal(t, "2001:db8::1", resolverHost("2001:db8::1"))
	require.Equal(t, "127.0.0.1:5353", resolverHost("127.0.0.1:5353"))
	require.Equal(t, "[2001:db8::1]:5353", resolverHost("[2001:db8::1]:5353"))
	require.Equal(t, "", resolverHost(""))
}

// TestResolveNamesRecordsResolver resolves names against a local battery and
// checks that the answering resolver is recorded per hostname and rendered in
// the JSON output, while the plain output stays a bare hostname.
func TestResolveNamesRecordsResolver(t *testing.T) {
	battery, err := simdns.Start(2, simdns.Config{BaseLatency: 200 * time.Microsecond, HitPercent: 100})
	require.Nil(t, err)
	defer battery.Stop()

	dir := t.TempDir()
	resolversFile := filepath.Join(dir, "resolvers.txt")
	require.Nil(t, os.WriteFile(resolversFile, []byte(strings.Join(battery.Addrs, "\n")+"\n"), 0o600))

	for _, jsonOutput := range []bool{true, false} {
		outputFile := filepath.Join(dir, fmt.Sprintf("out-%v.txt", jsonOutput))
		instance := &Instance{options: Options{
			ResolversFile:    resolversFile,
			Threads:          100,
			Retries:          3,
			WildcardsThreads: 4,
			Json:             jsonOutput,
			OutputFile:       outputFile,
		}}

		shstore, err := store.New("")
		require.Nil(t, err)

		names := make([]string, 20)
		for i := range names {
			names[i] = fmt.Sprintf("host%d.example.com", i)
		}
		err = instance.resolveNames(context.Background(), shstore, func(out chan<- string) error {
			for _, name := range names {
				out <- name
			}
			return nil
		})
		require.Nil(t, err)

		stored := map[string]struct{}{}
		shstore.Iterate(func(ip string, hostnames []string, counter int) {
			for _, hostname := range hostnames {
				stored[hostname] = struct{}{}
			}
		})
		require.NotEmpty(t, stored)
		allowed := map[string]struct{}{}
		for _, addr := range battery.Addrs {
			allowed[resolverHost(addr)] = struct{}{}
		}
		seenCustomPort := false
		for hostname := range stored {
			resolvers := shstore.GetResolvers(hostname)
			require.Len(t, resolvers, 1, hostname)
			_, ok := allowed[resolvers[0]]
			require.True(t, ok, "unexpected resolver %q for %s", resolvers[0], hostname)
			if strings.Contains(resolvers[0], ":") {
				seenCustomPort = true
			}
		}
		require.True(t, seenCustomPort, "custom resolver ports must be kept")

		require.Nil(t, instance.writeOutput(shstore))
		data, err := os.ReadFile(outputFile)
		require.Nil(t, err)
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		require.Len(t, lines, len(stored))
		for _, line := range lines {
			if !jsonOutput {
				_, ok := stored[line]
				require.True(t, ok, "plain output must be a bare hostname: %q", line)
				continue
			}
			var record struct {
				Hostname  string   `json:"hostname"`
				Resolvers []string `json:"resolvers"`
			}
			require.Nil(t, json.Unmarshal([]byte(line), &record), line)
			require.Equal(t, shstore.GetResolvers(record.Hostname), record.Resolvers, line)
		}
		shstore.Close()
	}
}

// TestResolveNamesIterativeOmitsResolvers checks that iterative mode records
// no resolver: the server that answers there is an authoritative nameserver,
// not one from the user's resolver list, so the JSON output must carry no
// "resolvers" field.
func TestResumeMidRunKeepsOutput(t *testing.T) {
	battery, err := simdns.Start(2, simdns.Config{BaseLatency: 20 * time.Millisecond, HitPercent: 100})
	require.Nil(t, err)
	defer battery.Stop()

	dir := t.TempDir()
	resolversFile := filepath.Join(dir, "resolvers.txt")
	require.Nil(t, os.WriteFile(resolversFile, []byte(strings.Join(battery.Addrs, "\n")+"\n"), 0o600))
	resumeFile := filepath.Join(dir, "resume.log")
	outputFile := filepath.Join(dir, "out.txt")

	options := Options{
		ResolversFile:    resolversFile,
		OutputFile:       outputFile,
		Threads:          10,
		Retries:          2,
		WildcardsThreads: 4,
		ResumeFile:       resumeFile,
	}
	instance, err := New(options)
	require.Nil(t, err)

	const total = 100
	var b strings.Builder
	for i := 0; i < total; i++ {
		fmt.Fprintf(&b, "host%d.example.com\n", i)
	}
	input := b.String()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopPolling := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopPolling:
				return
			default:
			}
			if data, err := os.ReadFile(resumeFile + ".results"); err == nil && strings.Count(string(data), "\n") >= 20 {
				cancel()
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	_ = instance.ProcessSubdomainsStreaming(ctx, strings.NewReader(input))
	close(stopPolling)

	instance2, err := New(options)
	require.Nil(t, err)
	require.Nil(t, instance2.ProcessSubdomainsStreaming(context.Background(), strings.NewReader(input)))

	data, err := os.ReadFile(outputFile)
	require.Nil(t, err)
	got := map[string]struct{}{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "" {
			got[line] = struct{}{}
		}
	}
	require.Len(t, got, total, "resumed run must keep all results in output")
}

func TestResolveNamesIterativeOmitsResolvers(t *testing.T) {
	// A single local server acts as the root and answers every name directly.
	root, err := simdns.Start(1, simdns.Config{BaseLatency: 200 * time.Microsecond, HitPercent: 100})
	require.Nil(t, err)
	defer root.Stop()

	outputFile := filepath.Join(t.TempDir(), "out.json")
	instance := &Instance{options: Options{
		Iterative:        true,
		iterativeRoots:   root.Addrs,
		Threads:          16,
		WildcardsThreads: 4,
		Json:             true,
		OutputFile:       outputFile,
	}}

	shstore, err := store.New("")
	require.Nil(t, err)
	defer shstore.Close()

	names := make([]string, 10)
	for i := range names {
		names[i] = fmt.Sprintf("host%d.example.com", i)
	}
	err = instance.resolveNames(context.Background(), shstore, func(out chan<- string) error {
		for _, name := range names {
			out <- name
		}
		return nil
	})
	require.Nil(t, err)

	stored := 0
	shstore.Iterate(func(ip string, hostnames []string, counter int) {
		for _, hostname := range hostnames {
			stored++
			require.Nil(t, shstore.GetResolvers(hostname), hostname)
		}
	})
	require.NotZero(t, stored, "the iterative engine must have resolved some names")

	require.Nil(t, instance.writeOutput(shstore))
	data, err := os.ReadFile(outputFile)
	require.Nil(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.NotEmpty(t, lines)
	for _, line := range lines {
		var record map[string]any
		require.Nil(t, json.Unmarshal([]byte(line), &record), line)
		require.NotContains(t, record, "resolvers", line)
		require.Equal(t, fmt.Sprintf(`{"hostname":%q}`, record["hostname"]), line)
	}
}
