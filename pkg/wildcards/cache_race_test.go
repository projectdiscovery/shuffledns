package wildcards

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Concurrent first-time probes for the same wildcard level must merge all
// discovered IPs rather than letting the last writer replace the cache entry.
func TestLookupHostPreservesConcurrentWildcardIPs(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	seen := 0
	assigned := make(map[string]net.IP)
	bothProbed := make(chan struct{})
	ips := []net.IP{net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2)}

	server := &dns.Server{
		PacketConn: conn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			q := req.Question[0]
			name := strings.ToLower(q.Name)

			var answerIP net.IP
			isProbe := strings.Index(name, ".") == 20
			if isProbe {
				mu.Lock()
				var ok bool
				answerIP, ok = assigned[name]
				if !ok {
					if seen < len(ips) {
						answerIP = ips[seen]
					} else {
						answerIP = ips[len(ips)-1]
					}
					assigned[name] = answerIP
					seen++
					if seen == 2 {
						close(bothProbed)
					}
				}
				mu.Unlock()

				select {
				case <-bothProbed:
				case <-time.After(2 * time.Second):
				}
			} else {
				answerIP = ips[0]
			}

			if q.Qtype == dns.TypeA && answerIP != nil {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
					A:   answerIP,
				})
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })

	resolver, err := NewResolver([]string{"example.test"}, 1, []string{conn.LocalAddr().String()})
	require.NoError(t, err)
	resolver.SetProbeCount(1)

	var wg sync.WaitGroup
	wg.Add(2)
	for _, host := range []string{"a.example.test", "b.example.test"} {
		go func(h string) {
			defer wg.Done()
			_, _ = resolver.LookupHost(h, []string{"192.0.2.1"})
		}(host)
	}
	wg.Wait()

	cached := resolver.GetAllWildcardIPs()
	require.Contains(t, cached, "10.0.0.1")
	require.Contains(t, cached, "10.0.0.2")
}
