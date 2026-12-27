package massdns

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/shuffledns/internal/simdns"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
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

// TestResumeMidRunKeepsOutput cancels a run midway, resumes it, and checks that
// the output holds every name and the resume files are removed afterwards.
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

	_, err = os.Stat(resumeFile)
	require.True(t, os.IsNotExist(err), "checkpoint must be removed after a finished run")
	_, err = os.Stat(resumeFile + ".results")
	require.True(t, os.IsNotExist(err), "results journal must be removed after a finished run")
}

func TestWriteOutputReportsWriteErrors(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skipf("/dev/full is unavailable: %s", err)
	}

	shstore, err := store.New(t.TempDir())
	require.Nil(t, err)
	defer shstore.Close()
	require.Nil(t, shstore.New("192.0.2.1", "example.com"))

	instance := &Instance{options: Options{OutputFile: "/dev/full", WildcardsThreads: 1}}
	require.NotNil(t, instance.writeOutput(shstore), "expected an error when the output file cannot be written")
}

// TestFailedOutputWriteKeepsResumeFiles checks that when -o can't be written
// (here /dev/full, which fails every write with ENOSPC) the run reports an
// error and the checkpoint and results journal stay on disk for a rerun.
func TestFailedOutputWriteKeepsResumeFiles(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("/dev/full not available")
	}
	battery, err := simdns.Start(2, simdns.Config{HitPercent: 100})
	require.Nil(t, err)
	defer battery.Stop()

	for _, caller := range []string{"subdomains", "domain"} {
		t.Run(caller, func(t *testing.T) {
			dir := t.TempDir()
			resolversFile := filepath.Join(dir, "resolvers.txt")
			require.Nil(t, os.WriteFile(resolversFile, []byte(strings.Join(battery.Addrs, "\n")+"\n"), 0o600))
			resumeFile := filepath.Join(dir, "resume.log")
			instance, err := New(Options{
				ResolversFile:    resolversFile,
				OutputFile:       "/dev/full",
				Domains:          []string{"example.com"},
				Threads:          10,
				Retries:          2,
				WildcardsThreads: 4,
				ResumeFile:       resumeFile,
			})
			require.Nil(t, err)

			if caller == "subdomains" {
				err = instance.ProcessSubdomainsStreaming(context.Background(), strings.NewReader("a.example.com\nb.example.com\n"))
			} else {
				wordlist := filepath.Join(dir, "words.txt")
				require.Nil(t, os.WriteFile(wordlist, []byte("a\nb\n"), 0o600))
				f, ferr := os.Open(wordlist)
				require.Nil(t, ferr)
				defer func() { _ = f.Close() }()
				err = instance.ProcessDomainStreaming(context.Background(), f)
			}
			require.NotNil(t, err, "a failed output write must be reported")

			_, err = os.Stat(resumeFile)
			require.Nil(t, err, "checkpoint must be kept when output was not written")
			journal, err := os.ReadFile(resumeFile + ".results")
			require.Nil(t, err, "results journal must be kept when output was not written")
			require.NotEmpty(t, journal)
		})
	}
}

// TestResumeFilesNotReusedAcrossRuns checks that a finished run leaves nothing
// behind: a second run with the same -resume path against other names must not
// replay the first run's results or skip its names.
func TestResumeFilesNotReusedAcrossRuns(t *testing.T) {
	battery, err := simdns.Start(2, simdns.Config{HitPercent: 100})
	require.Nil(t, err)
	defer battery.Stop()

	dir := t.TempDir()
	resolversFile := filepath.Join(dir, "resolvers.txt")
	require.Nil(t, os.WriteFile(resolversFile, []byte(strings.Join(battery.Addrs, "\n")+"\n"), 0o600))
	resumeFile := filepath.Join(dir, "resume.log")

	run := func(out, input string) string {
		instance, err := New(Options{
			ResolversFile:    resolversFile,
			OutputFile:       filepath.Join(dir, out),
			Threads:          10,
			Retries:          2,
			WildcardsThreads: 4,
			ResumeFile:       resumeFile,
		})
		require.Nil(t, err)
		require.Nil(t, instance.ProcessSubdomainsStreaming(context.Background(), strings.NewReader(input)))
		data, err := os.ReadFile(filepath.Join(dir, out))
		require.Nil(t, err)
		return string(data)
	}

	first := run("one.txt", "a.one.example\nb.one.example\n")
	require.Contains(t, first, "a.one.example")

	second := run("two.txt", "a.two.example\n")
	require.Contains(t, second, "a.two.example")
	require.NotContains(t, second, "one.example", "second run must not replay the first run's results")

	again := run("three.txt", "a.one.example\n")
	require.Contains(t, again, "a.one.example", "rerun must resolve names instead of skipping them")
}

func TestWriteOutputTrustedResolverAAAA(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.Nil(t, err)
	started := make(chan struct{})
	done := make(chan error, 1)
	server := &dns.Server{
		PacketConn:        conn,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			for _, q := range req.Question {
				if q.Qtype == dns.TypeAAAA {
					resp.Answer = append(resp.Answer, &dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET},
						AAAA: net.ParseIP("2001:db8::5"),
					})
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { done <- server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() {
		require.Nil(t, server.Shutdown())
		require.Nil(t, <-done)
	})

	dir := t.TempDir()
	trustedFile := filepath.Join(dir, "trusted.txt")
	require.Nil(t, os.WriteFile(trustedFile, []byte(conn.LocalAddr().String()+"\n"), 0o600))
	outputFile := filepath.Join(dir, "out.txt")
	instance := &Instance{options: Options{
		QueryType:        "AAAA",
		TrustedResolvers: trustedFile,
		OutputFile:       outputFile,
		Json:             true,
		WildcardsThreads: 2,
	}, wildcardStore: wildcards.NewStore()}
	shstore, err := store.New("")
	require.Nil(t, err)
	defer shstore.Close()
	require.Nil(t, shstore.Append("2001:db8::5", "v6.example.com"))

	require.Nil(t, instance.writeOutput(shstore))
	data, err := os.ReadFile(outputFile)
	require.Nil(t, err)
	require.Contains(t, string(data), "v6.example.com")
}

// TestResolveNamesIterativeOmitsResolvers checks that iterative mode records
// no resolver: the server that answers there is an authoritative nameserver,
// not one from the user's resolver list, so the JSON output must carry no
// "resolvers" field.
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

// With -auto-domain the wildcard resolver must learn the extracted domains,
// otherwise it skips every host as having no domain.
func TestAutoExtractRootDomainsReachesWildcardResolver(t *testing.T) {
	instance, err := New(Options{Retries: 1, WildcardsThreads: 1})
	require.Nil(t, err)
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("could not create store: %s", err)
	}
	defer st.Close()
	if err := st.Append("192.0.2.1", "www.example.com", "api.example.org"); err != nil {
		t.Fatalf("could not add hosts: %s", err)
	}

	if err := instance.autoExtractRootDomains(st); err != nil {
		t.Fatalf("could not extract root domains: %s", err)
	}

	var domains []string
	instance.wildcardResolver.Domains.Each(func(_ int, domain string) error {
		domains = append(domains, domain)
		return nil
	})
	slices.Sort(domains)
	if want := []string{"example.com", "example.org"}; !slices.Equal(domains, want) {
		t.Fatalf("expected wildcard resolver domains %v, got %v", want, domains)
	}
}
