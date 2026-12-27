package wildcards

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// zoneServer is a fake DNS server for three zones:
//   - wild.test answers every name with 10.0.0.1 (a wildcard)
//   - plain.test answers www.plain.test with 10.0.0.2 and NXDOMAIN for anything else
//   - broken.test answers www.broken.test with 10.0.0.3 and SERVFAIL for anything else,
//     so its wildcard check fails
func zoneServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	answer := func(response *dns.Msg, name string, ip net.IP) {
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   ip,
		})
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)
		isA := question.Qtype == dns.TypeA

		switch {
		case strings.HasSuffix(name, ".wild.test."):
			if isA {
				answer(response, question.Name, net.IPv4(10, 0, 0, 1))
			}
		case name == "www.plain.test.":
			if isA {
				answer(response, question.Name, net.IPv4(10, 0, 0, 2))
			}
		case name == "www.broken.test.":
			if isA {
				answer(response, question.Name, net.IPv4(10, 0, 0, 3))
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

// verdictLog collects the callback calls.
type verdictLog struct {
	mu    sync.Mutex
	calls []string
	last  map[string]Verdict
}

func (l *verdictLog) record(zone string, verdict Verdict) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, fmt.Sprintf("%s=%s", zone, verdict))
	if l.last == nil {
		l.last = make(map[string]Verdict)
	}
	l.last[zone] = verdict
}

func TestZoneVerdicts(t *testing.T) {
	address := zoneServer(t)
	resolver, err := NewResolver([]string{"wild.test", "plain.test", "broken.test"}, 1, []string{address})
	require.NoError(t, err)
	log := &verdictLog{}
	resolver.SetZoneVerdictCallback(log.record)

	isWildcard, _ := resolver.LookupHost("www.wild.test", []string{"10.0.0.1"})
	require.True(t, isWildcard)
	isWildcard, _ = resolver.LookupHost("www.plain.test", []string{"10.0.0.2"})
	require.False(t, isWildcard)
	isWildcard, _ = resolver.LookupHost("www.broken.test", []string{"10.0.0.3"})
	require.False(t, isWildcard, "a failed check still counts as not a wildcard for filtering")

	want := map[string]Verdict{
		"wild.test":   VerdictYes,
		"plain.test":  VerdictNo,
		"broken.test": VerdictUnknown,
	}
	require.Equal(t, want, resolver.ZoneVerdicts())
	require.Equal(t, want, log.last)
	require.Len(t, log.calls, 3, "one call per zone: %v", log.calls)

	// the given-up zone is not probed again and stays unknown
	isWildcard, _ = resolver.LookupHost("www.broken.test", []string{"10.0.0.3"})
	require.False(t, isWildcard)
	require.Equal(t, VerdictUnknown, resolver.ZoneVerdicts()["broken.test"])
	require.Len(t, log.calls, 3)
}

// Each level of a host gets its own verdict.
func TestZoneVerdictsPerLevel(t *testing.T) {
	address := zoneServer(t)
	resolver, err := NewResolver([]string{"plain.test"}, 1, []string{address})
	require.NoError(t, err)

	resolver.LookupHost("a.b.plain.test", []string{"10.0.0.9"})
	require.Equal(t, map[string]Verdict{
		"plain.test":   VerdictNo,
		"b.plain.test": VerdictNo,
	}, resolver.ZoneVerdicts())
}

// A zone whose first check fails is unknown until a later check gives a real answer.
func TestZoneVerdictUnknownThenNo(t *testing.T) {
	address, _ := probeServer(t, dns.RcodeServerFailure, dns.RcodeNameError)
	resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
	require.NoError(t, err)
	resolver.SetProbeCount(1)
	log := &verdictLog{}
	resolver.SetZoneVerdictCallback(log.record)

	resolver.LookupHost("first.example.test", []string{"10.0.0.1"})
	require.Equal(t, map[string]Verdict{"example.test": VerdictUnknown}, resolver.ZoneVerdicts())
	resolver.LookupHost("second.example.test", []string{"10.0.0.1"})
	require.Equal(t, map[string]Verdict{"example.test": VerdictNo}, resolver.ZoneVerdicts())
	require.Equal(t, []string{"example.test=unknown", "example.test=no"}, log.calls)
}

// A verdict never moves down: a stronger verdict is kept.
func TestRecordVerdictOnlyMovesUp(t *testing.T) {
	resolver, err := NewResolver(nil, 1, []string{"127.0.0.1:53"})
	require.NoError(t, err)
	log := &verdictLog{}
	resolver.SetZoneVerdictCallback(log.record)

	for _, verdict := range []Verdict{VerdictUnknown, VerdictNo, VerdictUnknown, VerdictYes, VerdictNo, VerdictUnknown} {
		resolver.recordVerdict("*.example.test", verdict)
	}
	require.Equal(t, map[string]Verdict{"example.test": VerdictYes}, resolver.ZoneVerdicts())
	require.Equal(t, []string{"example.test=unknown", "example.test=no", "example.test=yes"}, log.calls)
}

// Verdicts are safe to record and read from many goroutines (run with -race).
func TestZoneVerdictsConcurrent(t *testing.T) {
	address := zoneServer(t)
	resolver, err := NewResolver([]string{"wild.test", "plain.test", "broken.test"}, 1, []string{address})
	require.NoError(t, err)
	log := &verdictLog{}
	resolver.SetZoneVerdictCallback(log.record)

	var wg sync.WaitGroup
	for i := range 60 {
		zone := []string{"wild.test", "plain.test", "broken.test"}[i%3]
		wg.Go(func() { resolver.LookupHost(fmt.Sprintf("host%d.%s", i, zone), []string{"10.0.0.1"}) })
		wg.Go(func() { _ = resolver.ZoneVerdicts() })
	}
	wg.Wait()

	want := map[string]Verdict{
		"wild.test":   VerdictYes,
		"plain.test":  VerdictNo,
		"broken.test": VerdictUnknown,
	}
	require.Equal(t, want, resolver.ZoneVerdicts())
	require.Equal(t, want, log.last)
}
