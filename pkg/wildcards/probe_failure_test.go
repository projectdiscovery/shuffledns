package wildcards

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// noAddress stands for a NOERROR response without A record.
const noAddress = -1

// probeServer answers every A query with 10.0.0.1, except that the random probe
// names (their first label has 20 characters) get the response codes in rcodes
// first, one code per name. It returns its address and the probe names seen.
func probeServer(t *testing.T, rcodes ...int) (string, func() int) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	probes := 0
	codes := make(map[string]int)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)

		mu.Lock()
		code, seen := codes[name]
		if !seen && strings.Index(name, ".") == 20 {
			probes++
			if len(rcodes) > 0 {
				code, rcodes = rcodes[0], rcodes[1:]
			}
			codes[name] = code
		}
		mu.Unlock()

		if code == noAddress {
			_ = w.WriteMsg(response)
			return
		}
		response.Rcode = code
		if code == dns.RcodeSuccess && question.Qtype == dns.TypeA {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
				A:   net.IPv4(10, 0, 0, 1),
			})
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return probes
	}
}

// A failed probe tells nothing about a level, so it must not make a wildcard
// look like a normal level. Every sequence of three probe results is checked.
func TestLookupHostSurvivesFailedProbes(t *testing.T) {
	results := []int{dns.RcodeSuccess, noAddress, dns.RcodeNameError, dns.RcodeServerFailure, dns.RcodeRefused}
	for _, first := range results {
		for _, second := range results {
			for _, third := range results {
				rcodes := []int{first, second, third}
				// the first probe that doesn't fail decides whether the others count
				want := false
				for i, rcode := range rcodes {
					if rcode == dns.RcodeServerFailure || rcode == dns.RcodeRefused {
						continue
					}
					want = rcode != dns.RcodeNameError && slices.Contains(rcodes[i:], dns.RcodeSuccess)
					break
				}

				address, _ := probeServer(t, rcodes...)
				resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
				require.NoError(t, err)
				for _, host := range []string{"first.example.test", "second.example.test"} {
					isWildcard, _ := resolver.LookupHost(host, []string{"10.0.0.1"})
					require.Equal(t, want, isWildcard, "%s, probe results %v", host, rcodes)
				}
			}
		}
	}
}

// A level that never answers is given up, so it doesn't cost lookups for every host.
func TestLookupHostGivesUpFailingLevel(t *testing.T) {
	address, probes := probeServer(t, slices.Repeat([]int{dns.RcodeServerFailure}, 1000)...)
	resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
	require.NoError(t, err)
	for i := range 50 {
		isWildcard, _ := resolver.LookupHost(fmt.Sprintf("host%d.example.test", i), []string{"10.0.0.1"})
		require.False(t, isWildcard)
	}
	require.Equal(t, maxFailedProbes, probes())
}

// The same when many hosts are checked at once: after the first failures, no
// host sends more than the one probe that was already on its way.
func TestLookupHostGivesUpFailingLevelConcurrently(t *testing.T) {
	const hosts = 100
	address, probes := probeServer(t, slices.Repeat([]int{dns.RcodeServerFailure}, 1000)...)
	resolver, err := NewResolver([]string{"example.test"}, 1, []string{address})
	require.NoError(t, err)
	var wg sync.WaitGroup
	for i := range hosts {
		wg.Go(func() { resolver.LookupHost(fmt.Sprintf("host%d.example.test", i), []string{"10.0.0.1"}) })
	}
	wg.Wait()
	require.LessOrEqual(t, probes(), hosts+maxFailedProbes)
}
