package wildcards

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/gologger"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/rs/xid"
)

const DefaultWildcardProbeCount = 3
const reProbeCount = 2

// maxFailedProbes is the number of failed probes in a row after which a level is treated as
// normal, so that a level or resolver that never answers doesn't slow down every host.
const maxFailedProbes = 3

// Resolver represents a dns resolver for removing wildcards
type Resolver struct {
	Domains *sliceutil.SyncSlice[string]
	client  *dnsx.DNSX

	levelAnswersNormalCache *mapsutil.SyncLockMap[string, struct{}]
	wildcardAnswersCache    *mapsutil.SyncLockMap[string, wildcardAnswerCacheValue]

	// failedProbes holds the number of failed probes in a row (*atomic.Int32) for each level
	failedProbes sync.Map

	probeCount int

	// verdictMu guards verdicts and onVerdict
	verdictMu sync.Mutex
	verdicts  map[string]Verdict
	onVerdict func(zone string, verdict Verdict)
}

// Verdict is the outcome of the wildcard check of a zone (a level such as
// example.com or dev.example.com). It is only reported: filtering never uses it.
type Verdict string

const (
	// VerdictYes means the zone answers for random names: it is a wildcard.
	VerdictYes Verdict = "yes"
	// VerdictNo means the zone gave a normal answer (NXDOMAIN or no address) for random names.
	VerdictNo Verdict = "no"
	// VerdictUnknown means the check failed or timed out, so it is not known whether the zone
	// is a wildcard. For filtering such a zone counts as not a wildcard, as before.
	VerdictUnknown Verdict = "unknown"
)

// rank orders verdicts: a zone's verdict only moves up, from unknown to no to yes.
func (v Verdict) rank() int {
	switch v {
	case VerdictYes:
		return 2
	case VerdictNo:
		return 1
	default:
		return 0
	}
}

type wildcardAnswerCacheValue struct {
	IPS *mapsutil.SyncLockMap[string, struct{}]
}

// NewResolver initializes and creates a new resolver to find wildcards
func NewResolver(domains []string, retries int, resolvers []string) (*Resolver, error) {
	fqdns := sliceutil.NewSyncSlice[string]()
	fqdns.Append(domains...)
	resolver := &Resolver{
		Domains:                 fqdns,
		levelAnswersNormalCache: mapsutil.NewSyncLockMap[string, struct{}](),
		wildcardAnswersCache:    mapsutil.NewSyncLockMap[string, wildcardAnswerCacheValue](),
		probeCount:              DefaultWildcardProbeCount,
		verdicts:                make(map[string]Verdict),
	}

	options := dnsx.DefaultOptions
	options.BaseResolvers = resolvers
	options.MaxRetries = retries
	dnsResolver, err := dnsx.New(options)
	if err != nil {
		return nil, fmt.Errorf("could not create dns resolver: %w", err)
	}
	resolver.client = dnsResolver

	return resolver, nil
}

// SetProbeCount sets the number of probes to use for wildcard detection.
// Higher values improve detection of wildcards using DNS round-robin.
func (w *Resolver) SetProbeCount(count int) {
	if count > 0 {
		w.probeCount = count
	}
}

// SetZoneVerdictCallback sets a function called each time the wildcard verdict of a
// zone is first known or changes (it only moves from unknown to no to yes). Calls
// are serialized, so the last call for a zone holds its final verdict. The function
// must not call back into the resolver. It has no effect on filtering.
func (w *Resolver) SetZoneVerdictCallback(fn func(zone string, verdict Verdict)) {
	w.verdictMu.Lock()
	defer w.verdictMu.Unlock()
	w.onVerdict = fn
}

// ZoneVerdicts returns the wildcard verdict of every zone checked so far.
// Only zones that a host was checked against are present.
func (w *Resolver) ZoneVerdicts() map[string]Verdict {
	w.verdictMu.Lock()
	defer w.verdictMu.Unlock()
	verdicts := make(map[string]Verdict, len(w.verdicts))
	for zone, verdict := range w.verdicts {
		verdicts[zone] = verdict
	}
	return verdicts
}

// recordVerdict stores the verdict for the level of pattern (*.zone) unless the zone
// already has an equal or stronger one.
func (w *Resolver) recordVerdict(pattern string, verdict Verdict) {
	zone := strings.TrimPrefix(pattern, "*.")
	w.verdictMu.Lock()
	defer w.verdictMu.Unlock()
	if current, ok := w.verdicts[zone]; ok && current.rank() >= verdict.rank() {
		return
	}
	w.verdicts[zone] = verdict
	if w.onVerdict != nil {
		w.onVerdict(zone, verdict)
	}
}

// probeState is the outcome of probing a wildcard pattern.
type probeState uint8

const (
	// probeFailed: no usable response (timeout, SERVFAIL...), so nothing is known about the level
	probeFailed probeState = iota
	// probeNoAnswers: the level is not a wildcard
	probeNoAnswers
	probeResolved
	// probeGaveUp: too many failed probes in a row, so the level is treated as normal
	// although nothing is known about it
	probeGaveUp
)

// probeWildcardIPs probes the given wildcard pattern up to count times and returns all IPs found.
// The first queries run one by one until one doesn't fail: if it returns NXDOMAIN, the level is not
// a wildcard. The remaining queries run in parallel.
// After maxFailedProbes failures in a row, it returns probeGaveUp and the level is treated as
// not being a wildcard.
func (w *Resolver) probeWildcardIPs(pattern string, count int) ([]string, probeState) {
	ips := sliceutil.NewSyncSlice[string]()

	probe := func() probeState {
		probeHost := strings.ReplaceAll(pattern, "*.", xid.New().String()+".")
		in, err := w.client.QueryOne(probeHost)
		if err != nil || in == nil {
			return probeFailed
		}
		switch in.StatusCodeRaw {
		case dns.RcodeSuccess:
			ips.Append(in.A...)
			return probeResolved
		case dns.RcodeNameError:
			return probeNoAnswers
		default:
			return probeFailed
		}
	}

	value, _ := w.failedProbes.LoadOrStore(pattern, new(atomic.Int32))
	failures := value.(*atomic.Int32)

	state := probeFailed
	remaining := count
	for state == probeFailed && remaining > 0 {
		state = probe()
		remaining--
		if state != probeFailed {
			failures.Store(0)
		} else if failures.Add(1) >= maxFailedProbes {
			return nil, probeGaveUp
		}
	}
	if state != probeResolved {
		return nil, state
	}

	var wg sync.WaitGroup
	for range remaining {
		wg.Go(func() { probe() })
	}
	wg.Wait()

	if ips.Len() == 0 {
		return nil, probeNoAnswers
	}
	return sliceutil.Dedupe(ips.Slice), probeResolved
}

// generateWildcardPermutations generates wildcard permutations for a given subdomain
// and domain. It generates permutations for each level of the subdomain
// in reverse order.
func generateWildcardPermutations(subdomain, domain string) []string {
	var hosts []string
	subdomainTokens := strings.Split(subdomain, ".")

	var builder strings.Builder
	builder.Grow(len(subdomain) + len(domain) + 5)

	// Iterate from the reverse order. This way we generate the roots
	// first and allows us to do filtering faster, by trying out the root
	// like *.example.com first, and *.child.example.com in that order.
	// If we get matches for the root, we can skip the child and rest
	builder.WriteString("*.")
	builder.WriteString(domain)
	hosts = append(hosts, builder.String())
	builder.Reset()

	for i := len(subdomainTokens); i > 1; i-- {
		_, _ = builder.WriteString("*.")
		_, _ = builder.WriteString(strings.Join(subdomainTokens[i-1:], "."))
		_, _ = builder.WriteRune('.')
		_, _ = builder.WriteString(domain)
		hosts = append(hosts, builder.String())
		builder.Reset()
	}
	return hosts
}

// LookupHost returns wildcard IP addresses of a wildcard if it's a wildcard.
// To determine, first we split the target host by dots, create permutation
// of it's levels, check for wildcard on each one of them and if found any,
// we remove all the hosts that have this IP from the map.
func (w *Resolver) LookupHost(host string, knownIPs []string) (bool, map[string]struct{}) {
	wildcards := make(map[string]struct{})

	// RFC4343 - case insensitive domain
	host = strings.ToLower(host)

	var domain string
	w.Domains.Each(func(i int, domainCandidate string) error {
		domainCandidate = strings.ToLower(domainCandidate)
		if stringsutil.HasSuffixAny(host, "."+domainCandidate) {
			domain = domainCandidate
			// just to interrupt the iteration
			return errors.New("found domain")
		}
		return nil
	})

	// ignore records without domain (todo: might be interesting to detect dangling domains)
	if domain == "" {
		gologger.Info().Msgf("no domain found - skipping: %s", host)
		return false, nil
	}

	subdomainPart := strings.TrimSuffix(host, "."+domain)

	// create the wildcard generation prefix.
	// We use a rand prefix at the beginning like %rand%.domain.tld
	// A permutation is generated for each level of the subdomain.
	hosts := generateWildcardPermutations(subdomainPart, domain)

	// Iterate over all the hosts generated for rand.
	for _, h := range hosts {
		h = strings.TrimSuffix(h, ".")

		original := h

		// Check if we have already resolved this host level successfully
		// and if so, use the cached answer
		//
		// ex. *.campaigns.google.com is a wildcard so we cache it
		// and it is used always for resolutions in future.
		cachedValue, cachedValueOk := w.wildcardAnswersCache.Get(original)
		if cachedValueOk {
			for _, knownIP := range knownIPs {
				if _, ipExists := cachedValue.IPS.Get(knownIP); ipExists {
					return true, cachedValue.IPS.GetAll()
				}
			}
			// Cache hit but IP not found - re-probe to catch missed round-robin IPs
			if extraIPs, _ := w.probeWildcardIPs(original, reProbeCount); len(extraIPs) > 0 {
				for _, record := range extraIPs {
					wildcards[record] = struct{}{}
					_ = cachedValue.IPS.Set(record, struct{}{})
				}
				_ = w.wildcardAnswersCache.Set(original, cachedValue)
				for _, knownIP := range knownIPs {
					if _, ipExists := cachedValue.IPS.Get(knownIP); ipExists {
						return true, cachedValue.IPS.GetAll()
					}
				}
			}
		}

		// Check if this level provides a normal response
		// ex. *.google.com which is not a wildcard and returns NXDOMAIN
		if _, ok := w.levelAnswersNormalCache.Get(original); ok {
			continue
		}

		// Multi-probe to capture all round-robin IPs
		probeIPs, state := w.probeWildcardIPs(original, w.probeCount)
		switch state {
		case probeFailed:
			// don't cache it: the next host probes this level again
			w.recordVerdict(original, VerdictUnknown)
			continue
		case probeGaveUp:
			// filtering treats it as a normal level, but the verdict stays unknown
			w.recordVerdict(original, VerdictUnknown)
			_ = w.levelAnswersNormalCache.Set(original, struct{}{})
			continue
		case probeNoAnswers:
			w.recordVerdict(original, VerdictNo)
			_ = w.levelAnswersNormalCache.Set(original, struct{}{})
			continue
		}

		if len(probeIPs) > 0 {
			w.recordVerdict(original, VerdictYes)
			if !cachedValueOk {
				cachedValue.IPS = mapsutil.NewSyncLockMap[string, struct{}]()
			}
			for _, record := range probeIPs {
				wildcards[record] = struct{}{}
				_ = cachedValue.IPS.Set(record, struct{}{})
			}
			_ = w.wildcardAnswersCache.Set(original, cachedValue)
			for _, knownIP := range knownIPs {
				if _, ipExists := cachedValue.IPS.Get(knownIP); ipExists {
					return true, cachedValue.IPS.GetAll()
				}
			}

			// Resolve the host a few times to catch round-robin answers. It is
			// wildcard noise only when every address it answers with is one the
			// wildcard answered with: a host that also has an address of its own
			// is a real result, and matching a single answer used to hide it.
			var answered []string
			for i := 0; i < w.probeCount; i++ {
				in, err := w.client.QueryOne(host)
				if err != nil || in == nil || in.StatusCodeRaw != dns.RcodeSuccess {
					continue
				}
				answered = append(answered, in.A...)
			}
			if len(answered) > 0 && onlyWildcardAnswers(answered, cachedValue.IPS) {
				return true, cachedValue.IPS.GetAll()
			}
		}
	}

	// check if any of the knownIPs are among wildcards
	for _, knownIP := range knownIPs {
		if _, ok := wildcards[knownIP]; ok {
			return true, wildcards
		}
	}

	return false, wildcards
}

// onlyWildcardAnswers reports whether every address the host answered with is a
// known wildcard address. A wildcard zone answers every name under it with the
// same address, so a host that answered with that address and nothing else is
// noise; a host that also answered with an address of its own is not.
func onlyWildcardAnswers(addresses []string, wildcardIPs *mapsutil.SyncLockMap[string, struct{}]) bool {
	for _, address := range addresses {
		if _, ok := wildcardIPs.Get(address); !ok {
			return false
		}
	}
	return true
}

func (w *Resolver) GetAllWildcardIPs() map[string]struct{} {
	ips := make(map[string]struct{})

	for _, value := range w.wildcardAnswersCache.GetAll() {
		for ip := range value.IPS.GetAll() {
			ips[ip] = struct{}{}
		}
	}
	return ips
}
