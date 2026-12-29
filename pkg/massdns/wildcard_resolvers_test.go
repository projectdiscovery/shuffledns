package massdns

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/shuffledns/pkg/store"
	"github.com/stretchr/testify/require"
)

// wildcardZoneServer answers every name under wild.test with 10.0.0.1, the way
// a wildcard zone does, and answers real.wild.test with its own address too.
func wildcardZoneServer(t *testing.T) string {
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

// The wildcard probes have to reach the resolvers the run itself uses. A run
// with its own -r resolvers used to probe through the hardcoded public list, so
// against a zone only its resolvers can see, -sw found no wildcard and filtered
// nothing.
func TestWildcardFilterUsesTheRunsResolvers(t *testing.T) {
	address := wildcardZoneServer(t)
	resolversFile := filepath.Join(t.TempDir(), "resolvers.txt")
	require.NoError(t, os.WriteFile(resolversFile, []byte(address+"\n"), 0o600))

	instance, err := New(Options{
		Domains:        []string{"wild.test"},
		TempDir:        t.TempDir(),
		ResolversFile:  resolversFile,
		Retries:        1,
		StrictWildcard: true,
	})
	require.NoError(t, err)

	st, err := store.New(instance.options.TempDir)
	require.NoError(t, err)
	defer st.Close()
	require.NoError(t, st.Append("10.0.0.1", "noise.wild.test"))

	require.NoError(t, instance.filterWildcards(st))

	var left []string
	st.Iterate(func(ip string, hostnames []string, _ int) {
		left = append(left, hostnames...)
	})
	require.Empty(t, left, "the wildcard's address must be filtered out through the run's own resolvers")
}
