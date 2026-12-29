package massdns

import (
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/stretchr/testify/require"
)

// wildZoneServer is a fake DNS server for wild.test, a wildcard (10.0.0.1).
// Anything else is NXDOMAIN.
func wildZoneServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 60}
		switch {
		case strings.HasSuffix(strings.ToLower(question.Name), ".wild.test."):
			if question.Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{Hdr: header, A: net.IPv4(10, 0, 0, 1)})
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

// Unset, every hostname on a wildcard IP is removed with it; set, the
// hostnames KeepWildcardHost keeps stay, and the others are still removed.
func TestKeepWildcardHost(t *testing.T) {
	tests := []struct {
		name string
		keep func(string) bool
		left []string
	}{
		{name: "unset"},
		{
			name: "set",
			keep: func(hostname string) bool { return hostname == "real.wild.test" },
			left: []string{"10.0.0.1 real.wild.test"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolvers := filepath.Join(t.TempDir(), "resolvers.txt")
			require.NoError(t, os.WriteFile(resolvers, []byte(wildZoneServer(t)+"\n"), 0o600))

			instance, err := New(Options{
				Domains:          []string{"wild.test"},
				Retries:          1,
				TrustedResolvers: resolvers,
				TempDir:          t.TempDir(),
				WildcardsThreads: 10,
				StrictWildcard:   true,
				KeepWildcardHost: tt.keep,
			})
			require.NoError(t, err)

			st, err := store.New(instance.options.TempDir)
			require.NoError(t, err)
			defer st.Close()
			require.NoError(t, st.Append("10.0.0.1", "real.wild.test", "junk.wild.test"))

			require.NoError(t, instance.filterWildcards(st))

			var left []string
			st.Iterate(func(ip string, hostnames []string, _ int) {
				for _, hostname := range hostnames {
					left = append(left, ip+" "+hostname)
				}
			})
			sort.Strings(left)
			require.Equal(t, tt.left, left)

			_, kept := instance.keptWildcardHosts.Load("real.wild.test")
			require.Equal(t, tt.keep != nil, kept)
		})
	}
}
