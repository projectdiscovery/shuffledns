package massdns

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
	"github.com/stretchr/testify/require"
)

// verificationServer is a fake trusted resolver:
//   - ok.test answers with an address
//   - empty.test answers NOERROR with no address (a real negative)
//   - broken.test answers SERVFAIL
func verificationServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)
		switch name {
		case "ok.test.":
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, 10),
			})
		case "broken.test.":
			response.Rcode = dns.RcodeServerFailure
		case "nx.test.":
			response.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

func newVerificationResolver(t *testing.T, resolvers []string) *dnsx.DNSX {
	t.Helper()
	options := dnsx.DefaultOptions
	options.BaseResolvers = resolvers
	options.MaxRetries = 1
	options.Timeout = time.Second
	resolver, err := dnsx.New(options)
	require.NoError(t, err)
	return resolver
}

// A lookup the trusted resolver could not answer is a failure, not a negative
// answer: the host is unverified, and saying "not resolved" about it is a lie.
func TestVerifyWithTrustedResolverDistinguishesFailureFromNegative(t *testing.T) {
	instance := &Instance{options: Options{}}
	resolver := newVerificationResolver(t, []string{verificationServer(t)})

	resp, failed := instance.verifyWithTrustedResolver(resolver, "ok.test")
	require.False(t, failed)
	require.Len(t, resp.A, 1)
	require.Equal(t, "192.0.2.10", resp.A[0])

	resp, failed = instance.verifyWithTrustedResolver(resolver, "empty.test")
	require.False(t, failed, "an answer with no address is a real negative")
	require.Empty(t, resp.A)

	_, failed = instance.verifyWithTrustedResolver(resolver, "broken.test")
	require.True(t, failed, "SERVFAIL is a failure, not a negative answer")
}

// A negative answer stays a negative answer when another trusted resolver in
// the list fails: the retries rotate, and the last attempt may hit the one
// that does not answer.
func TestVerifyWithTrustedResolverKeepsNegativeWhenAnotherResolverFails(t *testing.T) {
	instance := &Instance{options: Options{}}
	server := verificationServer(t)

	resp, failed := instance.verifyWithTrustedResolver(newVerificationResolver(t, []string{server}), "nx.test")
	require.False(t, failed, "NXDOMAIN is a real negative")
	require.Empty(t, resp.A)

	options := dnsx.DefaultOptions
	options.BaseResolvers = []string{server, "127.0.0.1:1"}
	options.MaxRetries = 5
	options.Timeout = time.Second
	resolver, err := dnsx.New(options)
	require.NoError(t, err)
	for _, host := range []string{"nx.test", "empty.test", "nx.test", "empty.test"} {
		resp, failed := instance.verifyWithTrustedResolver(resolver, host)
		require.False(t, failed, "%s answered negatively by one resolver", host)
		require.Empty(t, resp.A)
	}
	for i := 0; i < 4; i++ {
		_, failed := instance.verifyWithTrustedResolver(resolver, "broken.test")
		require.True(t, failed, "SERVFAIL with an unreachable resolver is still a failure")
	}
}

// A resolver that cannot be reached at all must be a failure for every host.
func TestVerifyWithTrustedResolverUnreachableResolver(t *testing.T) {
	instance := &Instance{options: Options{}}
	resolver := newVerificationResolver(t, []string{"127.0.0.1:1"})

	_, failed := instance.verifyWithTrustedResolver(resolver, "ok.test")
	require.True(t, failed)
}

// writeOutput keeps the hosts the trusted resolver confirmed and drops the ones
// it answered negatively for. The unverified host is dropped too, but it is
// reported as unverified rather than as a negative answer.
func TestWriteOutputSeparatesUnverifiedHosts(t *testing.T) {
	resolversFile := filepath.Join(t.TempDir(), "trusted.txt")
	require.NoError(t, os.WriteFile(resolversFile, []byte(verificationServer(t)+"\n"), 0o600))
	outputFile := filepath.Join(t.TempDir(), "resolved.txt")

	instance := &Instance{
		options: Options{
			Domains:          []string{"test"},
			TempDir:          t.TempDir(),
			OutputFile:       outputFile,
			TrustedResolvers: resolversFile,
			WildcardsThreads: 4,
		},
		wildcardStore: wildcards.NewStore(),
	}

	shstore, err := store.New(t.TempDir())
	require.NoError(t, err)
	defer shstore.Close()

	require.NoError(t, shstore.Append("192.0.2.1", "ok.test"))
	require.NoError(t, shstore.Append("192.0.2.2", "empty.test"))
	require.NoError(t, shstore.Append("192.0.2.3", "broken.test"))

	require.NoError(t, instance.writeOutput(shstore))

	data, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	require.Equal(t, []string{"ok.test"}, lines)
}

// The wildcard list is written even when it is empty: a run that found no
// wildcards produced its list, and the file existing with nothing in it says so.
func TestDumpWildcardsToFileWritesEmptyList(t *testing.T) {
	instance := &Instance{options: Options{}, wildcardStore: wildcards.NewStore()}
	file := filepath.Join(t.TempDir(), "wildcards.txt")

	require.NoError(t, instance.DumpWildcardsToFile(file))
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Empty(t, data)
}

// A wildcard list that cannot be written is an error with the path in it.
func TestDumpWildcardsToFileReportsWriteError(t *testing.T) {
	instance := &Instance{options: Options{}, wildcardStore: wildcards.NewStore()}
	file := filepath.Join(t.TempDir(), "missing", "wildcards.txt")

	err := instance.DumpWildcardsToFile(file)
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrNotExist)
}

// An empty trusted resolver list is an error naming the file, not the DNS
// client's "resolvers list must not be empty", which does not say which file
// the user passed.
func TestNewReportsEmptyTrustedResolverList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trusted.txt")
	require.NoError(t, os.WriteFile(path, []byte("# no resolvers here\n"), 0o600))

	_, err := New(Options{TrustedResolvers: path, Domains: []string{"example.com"}})
	require.ErrorContains(t, err, "trusted resolver list has no resolvers")
	require.ErrorContains(t, err, path)
}
