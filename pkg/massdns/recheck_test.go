package massdns

import (
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/projectdiscovery/shuffledns/pkg/wildcards"
	"github.com/stretchr/testify/require"
)

// recheckZoneServer is a fake DNS server for two zones:
//   - late.test: a wildcard (10.0.0.1) whose first three random names get SERVFAIL
//   - v6.test: random names have an AAAA record and no A record; www.v6.test has A 10.0.0.9
//
// Anything else is NXDOMAIN.
func recheckZoneServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	failed := make(map[string]bool)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)
		header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 60}
		switch {
		case strings.HasSuffix(name, ".late.test."):
			mu.Lock()
			fail, seen := failed[name]
			if !seen {
				fail = len(failed) < 3
				failed[name] = fail
			}
			mu.Unlock()
			switch {
			case fail:
				response.Rcode = dns.RcodeServerFailure
			case question.Qtype == dns.TypeA:
				response.Answer = append(response.Answer, &dns.A{Hdr: header, A: net.IPv4(10, 0, 0, 1)})
			}
		case name == "www.v6.test.":
			if question.Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{Hdr: header, A: net.IPv4(10, 0, 0, 9)})
			}
		case strings.HasSuffix(name, ".v6.test."):
			if question.Qtype == dns.TypeAAAA {
				response.Answer = append(response.Answer, &dns.AAAA{Hdr: header, AAAA: net.ParseIP("2001:db8::1")})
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

// The wildcard options reach the wildcard check through New: unset, the late
// wildcard is given up (unknown, its host kept) and the IPv6 one looks normal;
// set, the late wildcard is found and filtered, and the IPv6 one is seen while
// its real host is kept.
func TestWildcardRecheckOptions(t *testing.T) {
	tests := []struct {
		name     string
		retries  int
		aaaa     bool
		left     []string
		verdicts map[string]wildcards.Verdict
	}{
		{
			name: "off",
			left: []string{"10.0.0.1 a.late.test", "10.0.0.9 www.v6.test"},
			verdicts: map[string]wildcards.Verdict{
				"late.test": wildcards.VerdictUnknown,
				"v6.test":   wildcards.VerdictNo,
			},
		},
		{
			name:    "on",
			retries: 2,
			aaaa:    true,
			left:    []string{"10.0.0.9 www.v6.test"},
			verdicts: map[string]wildcards.Verdict{
				"late.test": wildcards.VerdictYes,
				"v6.test":   wildcards.VerdictYes,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolvers := filepath.Join(t.TempDir(), "resolvers.txt")
			require.NoError(t, os.WriteFile(resolvers, []byte(recheckZoneServer(t)+"\n"), 0o600))

			var mu sync.Mutex
			verdicts := make(map[string]wildcards.Verdict)
			instance, err := New(Options{
				Domains:          []string{"late.test", "v6.test"},
				Retries:          1,
				TrustedResolvers: resolvers,
				TempDir:          t.TempDir(),
				WildcardsThreads: 10,
				StrictWildcard:   true,
				OnWildcardVerdict: func(zone string, verdict wildcards.Verdict) {
					mu.Lock()
					defer mu.Unlock()
					verdicts[zone] = verdict
				},
				WildcardProbeRetries: tt.retries,
				WildcardAAAA:         tt.aaaa,
			})
			require.NoError(t, err)

			st, err := store.New(instance.options.TempDir)
			require.NoError(t, err)
			defer st.Close()
			require.NoError(t, st.Append("10.0.0.1", "a.late.test"))
			require.NoError(t, st.Append("10.0.0.9", "www.v6.test"))

			require.NoError(t, instance.filterWildcards(st))

			var left []string
			st.Iterate(func(ip string, hostnames []string, _ int) {
				for _, hostname := range hostnames {
					left = append(left, ip+" "+hostname)
				}
			})
			sort.Strings(left)
			require.Equal(t, tt.left, left)

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tt.verdicts, verdicts)
		})
	}
}
