package wildcards

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

// roundRobinServer is a wildcard zone where one host also has an address of its
// own: every name under wild.test answers 10.0.0.1, and real.wild.test answers
// its own 10.0.0.9 as well.
func roundRobinServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		question := req.Question[0]
		response := new(dns.Msg)
		response.SetReply(req)
		name := strings.ToLower(question.Name)
		add := func(ip string) {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip),
			})
		}
		switch {
		case question.Qtype != dns.TypeA:
		case name == "real.wild.test.":
			add("10.0.0.9")
			add("10.0.0.1")
		case strings.HasSuffix(name, ".wild.test."):
			add("10.0.0.1")
		default:
			response.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

// A host that has an address of its own must not be treated as wildcard noise
// because one of its answers happens to be the wildcard's address: the round
// robin check used to match a single answer and drop the host with it.
func TestLookupHostKeepsAHostWithItsOwnAddress(t *testing.T) {
	resolver, err := NewResolver([]string{"wild.test"}, 1, []string{roundRobinServer(t)})
	require.NoError(t, err)

	isWildcard, _ := resolver.LookupHost("real.wild.test", []string{"10.0.0.9"})
	require.False(t, isWildcard, "a host with its own address is not wildcard noise")
}

// The wildcard itself is still recognised, including through the round robin
// answers of the host being checked.
func TestLookupHostStillFindsWildcardNoise(t *testing.T) {
	resolver, err := NewResolver([]string{"wild.test"}, 1, []string{roundRobinServer(t)})
	require.NoError(t, err)

	isWildcard, ips := resolver.LookupHost("noise.wild.test", []string{"10.0.0.1"})
	require.True(t, isWildcard, "a host that only answered with the wildcard's address is noise")
	require.Contains(t, ips, "10.0.0.1")
}

func TestOnlyWildcardAnswers(t *testing.T) {
	known := mapsutil.NewSyncLockMap[string, struct{}]()
	for _, ip := range []string{"10.0.0.1"} {
		_ = known.Set(ip, struct{}{})
	}
	require.True(t, onlyWildcardAnswers([]string{"10.0.0.1"}, known))
	require.True(t, onlyWildcardAnswers([]string{"10.0.0.1", "10.0.0.1"}, known))
	require.False(t, onlyWildcardAnswers([]string{"10.0.0.1", "10.0.0.9"}, known))
	require.False(t, onlyWildcardAnswers([]string{"10.0.0.9"}, known))
	require.True(t, onlyWildcardAnswers(nil, known))
}
