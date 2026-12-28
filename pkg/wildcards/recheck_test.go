package wildcards

import (
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A level whose first probes fail is given up after maxFailedProbes failures;
// with retries, the probes sent after them can still find the wildcard.
func TestProbeRetriesFindWildcardAfterFailures(t *testing.T) {
	failures := slices.Repeat([]int{dns.RcodeServerFailure}, maxFailedProbes)

	t.Run("off", func(t *testing.T) {
		address, probes := probeServer(t, failures...)
		resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
		require.NoError(t, err)
		isWildcard, _ := resolver.LookupHost("www.example.test", []string{"10.0.0.1"})
		require.False(t, isWildcard)
		require.Equal(t, maxFailedProbes, probes())
		require.Equal(t, VerdictUnknown, resolver.ZoneVerdicts()["example.test"])
	})

	t.Run("on", func(t *testing.T) {
		address, _ := probeServer(t, failures...)
		resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
		require.NoError(t, err)
		resolver.SetProbeRetries(2)
		isWildcard, _ := resolver.LookupHost("www.example.test", []string{"10.0.0.1"})
		require.True(t, isWildcard)
		require.Equal(t, VerdictYes, resolver.ZoneVerdicts()["example.test"])
	})
}

// Retries are bounded: a level that never answers is given up after
// maxFailedProbes+retries probes, and stays given up for later hosts.
func TestProbeRetriesGiveUp(t *testing.T) {
	const retries = 2
	address, probes := probeServer(t, slices.Repeat([]int{dns.RcodeServerFailure}, 1000)...)
	resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
	require.NoError(t, err)
	resolver.SetProbeRetries(retries)
	for _, host := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		isWildcard, _ := resolver.LookupHost(host, []string{"10.0.0.1"})
		require.False(t, isWildcard)
	}
	require.Equal(t, maxFailedProbes+retries, probes())
	require.Equal(t, VerdictUnknown, resolver.ZoneVerdicts()["example.test"])
}

// Retries only replace failed probes: a level that answers gets the usual probes.
func TestProbeRetriesDontAddProbes(t *testing.T) {
	for _, retries := range []int{0, 5} {
		address, probes := probeServer(t)
		resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
		require.NoError(t, err)
		resolver.SetProbeRetries(retries)
		isWildcard, _ := resolver.LookupHost("www.example.test", []string{"10.0.0.1"})
		require.True(t, isWildcard)
		require.Equal(t, DefaultWildcardProbeCount, probes(), "retries %d", retries)
	}
}

// Negative or zero retries keep the default.
func TestSetProbeRetriesIgnoresNonPositive(t *testing.T) {
	resolver, err := NewResolver([]string{"example.test"}, 1, []string{"127.0.0.1:53"})
	require.NoError(t, err)
	resolver.SetProbeRetries(-1)
	require.Zero(t, resolver.probeRetries)
	resolver.SetProbeRetries(0)
	require.Zero(t, resolver.probeRetries)
}

// dualStackServer is a fake DNS server for these zones:
//   - v6.test: random names have an AAAA record (2001:db8::1) and no A record;
//     www.v6.test has A 10.0.0.9
//   - v4.test: random names have A 10.0.0.1, and AAAA questions fail (SERVFAIL)
//   - flaky6.test: random names have no A record, and AAAA questions fail
//   - anything else is NXDOMAIN
func dualStackServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)
		header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 60}

		switch {
		case name == "www.v6.test.":
			if question.Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{Hdr: header, A: net.IPv4(10, 0, 0, 9)})
			}
		case strings.HasSuffix(name, ".v6.test."):
			if question.Qtype == dns.TypeAAAA {
				response.Answer = append(response.Answer, &dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")})
			}
		case strings.HasSuffix(name, ".v4.test."):
			switch question.Qtype {
			case dns.TypeA:
				response.Answer = append(response.Answer, &dns.A{Hdr: header, A: net.IPv4(10, 0, 0, 1)})
			case dns.TypeAAAA:
				response.Rcode = dns.RcodeServerFailure
			}
		case strings.HasSuffix(name, ".flaky6.test."):
			if question.Qtype == dns.TypeAAAA {
				response.Rcode = dns.RcodeServerFailure
			}
		default:
			response.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

func TestWildcardAAAA(t *testing.T) {
	tests := []struct {
		name       string
		domain     string
		host       string
		knownIP    string
		aaaa       bool
		verdict    Verdict
		isWildcard bool
		wantIP     string
	}{
		// Without AAAA, a level whose random names only have IPv6 addresses looks normal.
		{name: "v6 only, off", domain: "v6.test", host: "www.v6.test", knownIP: "10.0.0.9", verdict: VerdictNo},
		// With it, the level is a wildcard, but a real host with its own IPv4 address is kept.
		{name: "v6 only, on", domain: "v6.test", host: "www.v6.test", knownIP: "10.0.0.9", aaaa: true, verdict: VerdictYes, wantIP: "2001:db8::1"},
		// A failing AAAA question doesn't hide an IPv4 wildcard.
		{name: "v4 wildcard, off", domain: "v4.test", host: "www.v4.test", knownIP: "10.0.0.1", verdict: VerdictYes, isWildcard: true, wantIP: "10.0.0.1"},
		{name: "v4 wildcard, on", domain: "v4.test", host: "www.v4.test", knownIP: "10.0.0.1", aaaa: true, verdict: VerdictYes, isWildcard: true, wantIP: "10.0.0.1"},
		// No IPv4 address and a failing AAAA question: not known, rather than "no".
		{name: "aaaa fails, off", domain: "flaky6.test", host: "www.flaky6.test", knownIP: "10.0.0.5", verdict: VerdictNo},
		{name: "aaaa fails, on", domain: "flaky6.test", host: "www.flaky6.test", knownIP: "10.0.0.5", aaaa: true, verdict: VerdictUnknown},
	}
	address := dualStackServer(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver, err := NewResolver([]string{tt.domain}, 1, []string{address})
			require.NoError(t, err)
			if tt.aaaa {
				require.NoError(t, resolver.EnableAAAA())
			}
			isWildcard, ips := resolver.LookupHost(tt.host, []string{tt.knownIP})
			require.Equal(t, tt.isWildcard, isWildcard)
			require.Equal(t, tt.verdict, resolver.ZoneVerdicts()[tt.domain])
			if tt.wantIP != "" {
				require.Contains(t, ips, tt.wantIP)
			}
		})
	}
}
