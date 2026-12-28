package massdns

import (
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
	"github.com/stretchr/testify/require"
)

// verdictZoneServer is a fake DNS server: every name under wild.test resolves to
// 10.0.0.1, names under plain.test are NXDOMAIN and names under broken.test are
// SERVFAIL, so the wildcard check of broken.test fails.
func verdictZoneServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)
		switch {
		case strings.HasSuffix(name, ".wild.test."):
			if question.Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(10, 0, 0, 1),
				})
			}
		case strings.HasSuffix(name, ".broken.test."):
			response.Rcode = dns.RcodeServerFailure
		default:
			response.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

// filterVerdictInput runs filterWildcards over the same input and returns what is
// left in the store as "ip hostname" lines.
func filterVerdictInput(t *testing.T, address string, onVerdict func(string, wildcards.Verdict)) []string {
	t.Helper()
	domains := []string{"wild.test", "plain.test", "broken.test"}
	resolver, err := wildcards.NewResolver(domains, 1, []string{address})
	require.NoError(t, err)
	if onVerdict != nil {
		resolver.SetZoneVerdictCallback(onVerdict)
	}
	instance := &Instance{
		options: Options{
			Domains:          domains,
			TempDir:          t.TempDir(),
			WildcardsThreads: 10,
			StrictWildcard:   true,
		},
		wildcardStore:    wildcards.NewStore(),
		wildcardResolver: resolver,
	}

	st, err := store.New(instance.options.TempDir)
	require.NoError(t, err)
	defer st.Close()
	input := map[string][]string{
		"10.0.0.1": {"a.wild.test", "b.wild.test", "c.x.wild.test"},
		"10.0.0.2": {"www.plain.test", "api.plain.test"},
		"10.0.0.3": {"www.broken.test", "mail.broken.test"},
	}
	for ip, hosts := range input {
		require.NoError(t, st.Append(ip, hosts...))
	}

	require.NoError(t, instance.filterWildcards(st))

	var left []string
	st.Iterate(func(ip string, hostnames []string, _ int) {
		for _, hostname := range hostnames {
			left = append(left, ip+" "+hostname)
		}
	})
	sort.Strings(left)
	return left
}

// Reporting verdicts must not change filtering: the output is the same with and
// without the callback, and a zone whose check failed is kept, as before.
func TestWildcardVerdictsDoNotChangeFiltering(t *testing.T) {
	address := verdictZoneServer(t)
	want := []string{
		"10.0.0.2 api.plain.test",
		"10.0.0.2 www.plain.test",
		"10.0.0.3 mail.broken.test",
		"10.0.0.3 www.broken.test",
	}

	require.Equal(t, want, filterVerdictInput(t, address, nil))

	var mu sync.Mutex
	verdicts := make(map[string]wildcards.Verdict)
	onVerdict := func(zone string, verdict wildcards.Verdict) {
		mu.Lock()
		defer mu.Unlock()
		verdicts[zone] = verdict
	}
	require.Equal(t, want, filterVerdictInput(t, address, onVerdict))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, wildcards.VerdictYes, verdicts["wild.test"])
	require.Equal(t, wildcards.VerdictNo, verdicts["plain.test"])
	require.Equal(t, wildcards.VerdictUnknown, verdicts["broken.test"])
}

// New wires Options.OnWildcardVerdict to the wildcard resolver.
func TestNewWiresWildcardVerdictCallback(t *testing.T) {
	address := verdictZoneServer(t)
	dir := t.TempDir()
	resolversFile := dir + "/resolvers.txt"
	require.NoError(t, os.WriteFile(resolversFile, []byte(address+"\n"), 0o600))

	var got []string
	instance, err := New(Options{
		Domains:           []string{"plain.test"},
		TrustedResolvers:  resolversFile,
		Retries:           1,
		OnWildcardVerdict: func(zone string, verdict wildcards.Verdict) { got = append(got, zone+"="+string(verdict)) },
	})
	require.NoError(t, err)
	instance.wildcardResolver.LookupHost("www.plain.test", []string{"10.0.0.2"})
	require.Equal(t, []string{"plain.test=no"}, got)
}
