package massdns

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
	"github.com/stretchr/testify/require"
)

// dualAddressServer is a fake trusted resolver. real.plain.test answers with an
// address of its own and with the wildcard's, noise.plain.test answers with the
// wildcard's only, and everything else is NXDOMAIN.
func dualAddressServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)
		add := func(ip net.IP) {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   ip,
			})
		}
		switch {
		case strings.HasPrefix(name, "real.") && question.Qtype == dns.TypeA:
			add(net.IPv4(10, 0, 0, 9))
			add(net.IPv4(10, 0, 0, 1))
		case strings.HasPrefix(name, "noise.") && question.Qtype == dns.TypeA:
			add(net.IPv4(10, 0, 0, 1))
		default:
			response.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

// writeVerified runs writeOutput over a store seeded with the given buckets and
// returns the hosts it printed. 10.0.0.1 is the wildcard address.
func writeVerified(t *testing.T, buckets map[string][]string) string {
	t.Helper()
	address := dualAddressServer(t)
	resolversFile := filepath.Join(t.TempDir(), "resolvers.txt")
	require.NoError(t, os.WriteFile(resolversFile, []byte(address+"\n"), 0o600))

	outputFile := filepath.Join(t.TempDir(), "resolved.txt")
	instance := &Instance{
		options: Options{
			Domains:          []string{"plain.test"},
			TempDir:          t.TempDir(),
			WildcardsThreads: 10,
			OutputFile:       outputFile,
			TrustedResolvers: resolversFile,
		},
		wildcardStore: wildcards.NewStore(),
	}
	require.NoError(t, instance.wildcardStore.Set("10.0.0.1"))

	st, err := store.New(instance.options.TempDir)
	require.NoError(t, err)
	defer st.Close()
	for ip, hostnames := range buckets {
		require.NoError(t, st.Append(ip, hostnames...))
	}

	require.NoError(t, instance.writeOutput(st))
	content, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	return string(content)
}

// A host that has an address of its own must survive the trusted-resolver check
// even when the resolver also answers with the wildcard's address: one matching
// address used to drop the host, and with it the only evidence that it exists.
func TestWriteOutputKeepsHostWithItsOwnAddress(t *testing.T) {
	out := writeVerified(t, map[string][]string{
		"10.0.0.9": {"real.plain.test"},
	})
	require.Contains(t, out, "real.plain.test", "a host with its own address must not be hidden by the wildcard")
}

// The filter still works: a host whose only address is the wildcard's is noise.
func TestWriteOutputDropsHostWithOnlyWildcardAddresses(t *testing.T) {
	out := writeVerified(t, map[string][]string{
		"10.0.0.1": {"noise.plain.test"},
	})
	require.NotContains(t, out, "noise.plain.test", "a host that resolved to the wildcard's address alone is noise")
}

func TestAllWildcardAddresses(t *testing.T) {
	wildcardStore := wildcards.NewStore()
	require.NoError(t, wildcardStore.Set("10.0.0.1"))

	require.True(t, allWildcardAddresses([]string{"10.0.0.1"}, wildcardStore))
	require.True(t, allWildcardAddresses([]string{"10.0.0.1", "10.0.0.1"}, wildcardStore))
	require.False(t, allWildcardAddresses([]string{"10.0.0.1", "10.0.0.9"}, wildcardStore))
	require.False(t, allWildcardAddresses([]string{"10.0.0.9"}, wildcardStore))
	require.False(t, allWildcardAddresses(nil, wildcardStore))
}
