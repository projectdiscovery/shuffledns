package resolve

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startTestServer spins up an in-process UDP DNS server that answers A queries
// for names present in the zone map and NXDOMAIN otherwise.
func startTestServer(t *testing.T, zone map[string]string) (string, func()) {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 {
			q := r.Question[0]
			if ip, ok := zone[q.Name]; ok && q.Qtype == dns.TypeA {
				rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", q.Name, ip))
				m.Answer = append(m.Answer, rr)
			} else {
				m.Rcode = dns.RcodeNameError
			}
		}
		_ = w.WriteMsg(m)
	})

	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()

	// give the server a moment to start
	time.Sleep(50 * time.Millisecond)

	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func TestResolveBasic(t *testing.T) {
	zone := map[string]string{
		"a.example.com.": "1.1.1.1",
		"b.example.com.": "2.2.2.2",
		"c.example.com.": "3.3.3.3",
	}
	addr, stop := startTestServer(t, zone)
	defer stop()

	var mu sync.Mutex
	got := make(map[string][]string)
	nx := make(map[string]struct{})

	client, err := New(Options{
		Resolvers:   []string{addr},
		Concurrency: 100,
		SocketCount: 2,
		Timeout:     time.Second,
		MaxRetries:  2,
		OnResult: func(r Result) {
			mu.Lock()
			defer mu.Unlock()
			switch r.Rcode {
			case dns.RcodeSuccess:
				got[r.Name] = r.A
			case dns.RcodeNameError:
				nx[r.Name] = struct{}{}
			}
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string)
	go func() {
		defer close(input)
		for _, n := range []string{"a.example.com", "b.example.com", "c.example.com", "missing.example.com"} {
			input <- n
		}
	}()

	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"1.1.1.1"}, got["a.example.com"])
	require.Equal(t, []string{"2.2.2.2"}, got["b.example.com"])
	require.Equal(t, []string{"3.3.3.3"}, got["c.example.com"])
	require.Contains(t, nx, "missing.example.com")
}

// TestResolveBatchModes verifies that every batching strategy resolves the same
// set of names correctly. Batching only changes the send/recv syscall path, so
// results must be identical regardless of mode (on platforms without
// sendmmsg/recvmmsg the batch path transparently degrades to single I/O).
func TestResolveBatchModes(t *testing.T) {
	zone := make(map[string]string)
	const total = 1500
	for i := 0; i < total; i++ {
		zone[fmt.Sprintf("host%d.example.com.", i)] = fmt.Sprintf("10.1.%d.%d", i/256, i%256)
	}
	addr, stop := startTestServer(t, zone)
	defer stop()

	for _, tc := range []struct {
		name string
		mode BatchMode
	}{
		{"disabled", BatchDisabled},
		{"enabled", BatchEnabled},
		{"adaptive", BatchAdaptive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			seen := make(map[string]struct{})

			client, err := New(Options{
				Resolvers:   []string{addr},
				Concurrency: 500,
				SocketCount: 4,
				Timeout:     time.Second,
				MaxRetries:  3,
				Batch:       tc.mode,
				BatchSize:   16,
				OnResult: func(r Result) {
					if r.Rcode == dns.RcodeSuccess && len(r.A) > 0 {
						mu.Lock()
						seen[r.Name] = struct{}{}
						mu.Unlock()
					}
				},
			})
			require.NoError(t, err)
			defer client.Close()

			input := make(chan string)
			go func() {
				defer close(input)
				for i := 0; i < total; i++ {
					input <- fmt.Sprintf("host%d.example.com", i)
				}
			}()

			require.NoError(t, client.Run(context.Background(), input))

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, total, len(seen), "all names should resolve in %s mode", tc.name)
		})
	}
}

// TestRecordTypesAndFlags spins up a server that records the recursion-desired
// bit and EDNS0 presence, answers TXT, and verifies the resolver encodes
// queries correctly (EDNS0 on by default, RD configurable) and parses TXT.
func TestRecordTypesAndFlags(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var sawEDNS, sawRD atomic.Bool
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.IsEdns0() != nil {
			sawEDNS.Store(true)
		}
		if r.RecursionDesired {
			sawRD.Store(true)
		}
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeTXT {
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN TXT \"hello-world\"", r.Question[0].Name))
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)
	addr := pc.LocalAddr().String()

	var mu sync.Mutex
	var txt []string
	client, err := New(Options{
		Resolvers:   []string{addr},
		QueryType:   dns.TypeTXT,
		Concurrency: 16,
		SocketCount: 1,
		Timeout:     time.Second,
		MaxRetries:  2,
		NoRecurse:   true, // RD must NOT be set
		OnResult: func(r Result) {
			mu.Lock()
			txt = append(txt, r.TXT...)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string, 1)
	input <- "example.com"
	close(input)
	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, txt, "hello-world", "TXT record should be parsed")
	require.True(t, sawEDNS.Load(), "queries should advertise EDNS0 by default")
	require.False(t, sawRD.Load(), "NoRecurse should clear the RD bit")
}

// TestAllFeaturesEnabled verifies that turning on the full feature set (health
// scoring, adaptive concurrency, adaptive batching, cross-check, source
// verification, TCP fallback) still resolves every name correctly.
func TestAllFeaturesEnabled(t *testing.T) {
	zone := make(map[string]string)
	const total = 1000
	for i := 0; i < total; i++ {
		zone[fmt.Sprintf("h%d.example.com.", i)] = fmt.Sprintf("10.2.%d.%d", i/256, i%256)
	}
	addr1, stop1 := startTestServer(t, zone)
	defer stop1()
	addr2, stop2 := startTestServer(t, zone)
	defer stop2()

	var mu sync.Mutex
	seen := make(map[string]struct{})
	client, err := New(Options{
		Resolvers:           []string{addr1, addr2},
		Concurrency:         300,
		SocketCount:         4,
		Timeout:             time.Second,
		MaxRetries:          3,
		Batch:               BatchAdaptive,
		ResolverHealth:      true,
		AdaptiveConcurrency: true,
		CrossCheck:          true,
		OnResult: func(r Result) {
			if r.Rcode == dns.RcodeSuccess && len(r.A) > 0 {
				mu.Lock()
				seen[r.Name] = struct{}{}
				mu.Unlock()
			}
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string)
	go func() {
		defer close(input)
		for i := 0; i < total; i++ {
			input <- fmt.Sprintf("h%d.example.com", i)
		}
	}()
	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, total, len(seen), "all names should resolve with all features enabled")
}

// TestHooks verifies the lifecycle hooks fire and that the package-level
// Resolve convenience entry point collects results.
func TestHooks(t *testing.T) {
	zone := map[string]string{
		"a.example.com.": "1.1.1.1",
		"b.example.com.": "2.2.2.2",
	}
	addr, stop := startTestServer(t, zone)
	defer stop()

	var queries, responses atomic.Int64

	results, err := Resolve(context.Background(), Options{
		Resolvers:   []string{addr},
		Concurrency: 16,
		SocketCount: 1,
		Timeout:     time.Second,
		MaxRetries:  2,
		Hooks: Hooks{
			OnQuery:    func(QueryInfo) { queries.Add(1) },
			OnResponse: func(QueryInfo, *dns.Msg) { responses.Add(1) },
		},
	}, []string{"a.example.com", "b.example.com", "missing.example.com"})
	require.NoError(t, err)

	require.Len(t, results, 3, "Resolve should collect a result per name")
	require.GreaterOrEqual(t, queries.Load(), int64(3), "OnQuery should fire per name")
	require.GreaterOrEqual(t, responses.Load(), int64(3), "OnResponse should fire per answered query")
}

// TestHookTimeout verifies OnTimeout fires when a resolver never answers.
func TestHookTimeout(t *testing.T) {
	// a black-hole UDP socket that accepts but never replies
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = pc.Close() }()

	var timeouts atomic.Int64
	client, err := New(Options{
		Resolvers:   []string{pc.LocalAddr().String()},
		Concurrency: 4,
		SocketCount: 1,
		Timeout:     100 * time.Millisecond,
		MaxRetries:  2,
		Hooks:       Hooks{OnTimeout: func(QueryInfo) { timeouts.Add(1) }},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string, 1)
	input <- "dead.example.com"
	close(input)
	require.NoError(t, client.Run(context.Background(), input))
	require.GreaterOrEqual(t, timeouts.Load(), int64(1), "OnTimeout should fire for an unanswered query")
}

func TestResolveManyNames(t *testing.T) {
	zone := make(map[string]string)
	const total = 2000
	for i := 0; i < total; i++ {
		zone[fmt.Sprintf("host%d.example.com.", i)] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
	}
	addr, stop := startTestServer(t, zone)
	defer stop()

	var count int64
	var mu sync.Mutex
	seen := make(map[string]struct{})

	client, err := New(Options{
		Resolvers:   []string{addr},
		Concurrency: 500,
		SocketCount: 4,
		Timeout:     time.Second,
		MaxRetries:  3,
		OnResult: func(r Result) {
			if r.Rcode == dns.RcodeSuccess && len(r.A) > 0 {
				mu.Lock()
				seen[r.Name] = struct{}{}
				count++
				mu.Unlock()
			}
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string)
	go func() {
		defer close(input)
		for i := 0; i < total; i++ {
			input <- fmt.Sprintf("host%d.example.com", i)
		}
	}()

	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, total, len(seen), "all names should resolve")
}

// TestSingleFamilySockets checks that a single-family resolver set binds
// single-family sockets even when batching is off. On macOS a dual-stack socket
// can share its port with another process's IPv4 socket, which then receives
// the replies, so every query on that socket times out.
func TestSingleFamilySockets(t *testing.T) {
	for _, batch := range []BatchMode{BatchDisabled, BatchAdaptive} {
		c, err := New(Options{Resolvers: []string{"127.0.0.1:53"}, Batch: batch})
		require.NoError(t, err)
		for _, s := range c.sockets {
			local := s.conn.LocalAddr().(*net.UDPAddr)
			require.NotNil(t, local.IP.To4(), "IPv4 resolvers must use udp4 sockets, got %s", local)
			require.Equal(t, 4, s.family)
		}
		c.Close()
	}

	// extended input may name IPv6 resolvers, so it keeps dual-stack sockets
	c, err := New(Options{Resolvers: []string{"127.0.0.1:53"}, Batch: BatchDisabled, ExtendedInput: true})
	require.NoError(t, err)
	require.Equal(t, 0, c.sockets[0].family)
	c.Close()
}

// TestRunCancelsUnderQPS checks that cancelling the context unblocks a
// dispatcher waiting for a limiter token.
func TestRunCancelsUnderQPS(t *testing.T) {
	client, err := New(Options{
		Resolvers:   []string{"127.0.0.1:53"},
		Concurrency: 1,
		SocketCount: 1,
		Timeout:     time.Second,
		QPS:         1,
	})
	require.NoError(t, err)
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	input := make(chan string, 1)
	input <- "a.example.com"
	close(input)
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx, input) }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after context cancellation under QPS limit")
	}
}

// TestCrossCheckSingleResolverExtendedInput checks that a per-name resolver
// from extended input does not panic cross verification with one global
// resolver.
func TestCrossCheckSingleResolverExtendedInput(t *testing.T) {
	zone := map[string]string{"a.example.com.": "1.1.1.1"}
	addr, stop := startTestServer(t, zone)
	defer stop()

	var mu sync.Mutex
	var got []string
	client, err := New(Options{
		Resolvers:     []string{addr},
		Concurrency:   4,
		SocketCount:   1,
		Timeout:       time.Second,
		MaxRetries:    1,
		ExtendedInput: true,
		CrossCheck:    true,
		OnResult: func(r Result) {
			mu.Lock()
			got = append(got, r.A...)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string, 1)
	input <- "a.example.com " + addr
	close(input)
	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"1.1.1.1"}, got)
}

// TestVerifyIgnoresWrongSource checks that a reply from another source port is
// ignored while the genuine reply from the queried resolver is accepted.
func TestVerifyIgnoresWrongSource(t *testing.T) {
	spoofConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = spoofConn.Close() }()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		clientAddr := w.RemoteAddr().(*net.UDPAddr)
		spoof := new(dns.Msg)
		spoof.SetReply(r)
		rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 6.6.6.6", r.Question[0].Name))
		spoof.Answer = []dns.RR{rr}
		if packet, err := spoof.Pack(); err == nil {
			_, _ = spoofConn.WriteTo(packet, clientAddr)
		}
		time.Sleep(20 * time.Millisecond)
		reply := new(dns.Msg)
		reply.SetReply(r)
		rr, _ = dns.NewRR(fmt.Sprintf("%s 60 IN A 1.1.1.1", r.Question[0].Name))
		reply.Answer = []dns.RR{rr}
		_ = w.WriteMsg(reply)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	var mu sync.Mutex
	var got []string
	client, err := New(Options{
		Resolvers:   []string{pc.LocalAddr().String()},
		Concurrency: 1,
		SocketCount: 1,
		Timeout:     time.Second,
		MaxRetries:  1,
		OnResult: func(r Result) {
			mu.Lock()
			got = append(got, r.A...)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string, 1)
	input <- "a.example.com"
	close(input)
	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"1.1.1.1"}, got)
}

// TestVerifyIgnoresMismatchedQuestion checks that a reply whose question name
// differs from the query is ignored in favor of the genuine reply.
func TestVerifyIgnoresMismatchedQuestion(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		wrong := new(dns.Msg)
		wrong.SetReply(r)
		wrong.Question[0].Name = "other.example.com."
		rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 6.6.6.6", r.Question[0].Name))
		wrong.Answer = []dns.RR{rr}
		_ = w.WriteMsg(wrong)
		time.Sleep(20 * time.Millisecond)
		reply := new(dns.Msg)
		reply.SetReply(r)
		rr, _ = dns.NewRR(fmt.Sprintf("%s 60 IN A 1.1.1.1", r.Question[0].Name))
		reply.Answer = []dns.RR{rr}
		_ = w.WriteMsg(reply)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	defer func() { _ = srv.Shutdown() }()
	time.Sleep(50 * time.Millisecond)

	var mu sync.Mutex
	var got []string
	client, err := New(Options{
		Resolvers:   []string{pc.LocalAddr().String()},
		Concurrency: 1,
		SocketCount: 1,
		Timeout:     time.Second,
		MaxRetries:  1,
		OnResult: func(r Result) {
			mu.Lock()
			got = append(got, r.A...)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string, 1)
	input <- "a.example.com"
	close(input)
	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"1.1.1.1"}, got)
}

// TestTruncatedUDPFallsBackToTCP checks that a truncated UDP reply is
// re-resolved over TCP and the full answer is delivered.
func TestTruncatedUDPFallsBackToTCP(t *testing.T) {
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := tcpListener.Addr().String()
	pc, err := net.ListenPacket("udp", addr)
	require.NoError(t, err)

	startedTCP := make(chan struct{})
	startedUDP := make(chan struct{})
	tcpSrv := &dns.Server{
		Listener:          tcpListener,
		NotifyStartedFunc: func() { close(startedTCP) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			reply := new(dns.Msg)
			reply.SetReply(r)
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 1.1.1.1", r.Question[0].Name))
			reply.Answer = []dns.RR{rr}
			_ = w.WriteMsg(reply)
		}),
	}
	udpSrv := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(startedUDP) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			reply := new(dns.Msg)
			reply.SetReply(r)
			reply.Truncated = true
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	go func() { _ = udpSrv.ActivateAndServe() }()
	<-startedTCP
	<-startedUDP
	defer func() { _ = tcpSrv.Shutdown() }()
	defer func() { _ = udpSrv.Shutdown() }()

	var mu sync.Mutex
	var got []Result
	client, err := New(Options{
		Resolvers:   []string{addr},
		Concurrency: 1,
		SocketCount: 1,
		Timeout:     time.Second,
		MaxRetries:  1,
		OnResult: func(r Result) {
			mu.Lock()
			got = append(got, r)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer client.Close()

	input := make(chan string, 1)
	input <- "a.example.com"
	close(input)
	require.NoError(t, client.Run(context.Background(), input))

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, got, 1)
	require.True(t, got[0].TCP)
	require.Equal(t, []string{"1.1.1.1"}, got[0].A)
}

// TestUDPSizeCapped checks that advertised UDP payload size stays within the
// 4096-byte read buffer and does not wrap uint16.
func TestUDPSizeCapped(t *testing.T) {
	for _, size := range []int{8192, 70000} {
		c, err := New(Options{Resolvers: []string{"127.0.0.1:53"}, Batch: BatchDisabled, UDPSize: size})
		require.NoError(t, err)
		require.Equal(t, uint16(4096), c.udpSize)
		c.Close()
	}
}

// TestRetryRotatesResolver checks that a retry never goes back to the resolver
// of the previous attempt, so one dead resolver costs at most one timeout.
func TestRetryRotatesResolver(t *testing.T) {
	c, err := New(Options{Resolvers: []string{"127.0.0.1:53", "127.0.0.2:53", "127.0.0.3:53"}})
	require.NoError(t, err)
	defer c.Close()
	for i := 0; i < 1000; i++ {
		prev := i % 3
		require.NotEqual(t, prev, c.pickResolver(1+i%4, prev))
	}
}
