package tlsprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Target is one endpoint to scan.
type Target struct {
	Host     string
	Port     int
	SNI      string // server_name; defaults to Host when Host is a name
	StartTLS string // "", or a key of StartTLSPorts
}

// Options controls a scan. Zero values take the defaults (SPEC §7.2, D-066).
type Options struct {
	Rules          *rules.Rules
	Dialer         Dialer
	Resolver       Resolver
	Timeout        time.Duration // per connection
	Concurrency    int           // connections at once to the target
	Rate           float64       // connection attempts per second; negative = unlimited (tests)
	MaxConnections int
	TicketWindow   time.Duration // how long to wait for TLS 1.3 session tickets (D-069)
	Rand           io.Reader
	Now            func() time.Time
	Sleep          func(context.Context, time.Duration) error
	// Record, when set, receives the raw bytes the server sent for each named probe
	// (go test -tags integration -record; the captures become unit-test fixtures).
	Record func(name string, data []byte)
}

// DefaultDialer and DefaultResolver are used when Options leave them nil. Tests replace them
// (internal/nettest) so that no test reaches the network unless it injects its own (D-101).
var (
	DefaultDialer   Dialer   = &net.Dialer{}
	DefaultResolver Resolver = net.DefaultResolver
)

func (o Options) withDefaults() Options {
	if o.Dialer == nil {
		o.Dialer = DefaultDialer
	}
	if o.Resolver == nil {
		o.Resolver = DefaultResolver
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Concurrency <= 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.Rate == 0 {
		o.Rate = DefaultRate
	}
	if o.MaxConnections <= 0 {
		o.MaxConnections = DefaultMaxConnections
	}
	if o.TicketWindow <= 0 {
		o.TicketWindow = DefaultTicketWindow
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		o.Sleep = sleepCtx
	}
	return o
}

type scanner struct {
	o     Options
	t     Target
	addr  string
	sni   string
	sem   chan struct{}
	lim   *limiter
	conns atomic.Int64

	mu    sync.Mutex
	res   *Result
	names map[string]int
}

// legacyFlight is what an accepted TLS 1.2 (or earlier) hello returned.
type legacyFlight struct {
	version uint16
	resp    *response
}

// Scan enumerates a TLS endpoint (SPEC §8.1). It returns an error only when the target cannot
// be reached or the scan had to stop (connection limit, cancellation); everything the server
// refused is part of the Result.
func Scan(ctx context.Context, t Target, o Options) (*Result, error) {
	o = o.withDefaults()
	if o.Rules == nil {
		return nil, &Error{Kind: KindInvalid, Err: errors.New("tlsprobe: no rules")}
	}
	if t.Port < 1 || t.Port > 65535 {
		return nil, &Error{Kind: KindInvalid, Err: fmt.Errorf("tlsprobe: port %d out of range", t.Port)}
	}
	if t.StartTLS != "" {
		if _, ok := StartTLSPorts[t.StartTLS]; !ok {
			return nil, &Error{Kind: KindInvalid, Err: fmt.Errorf("tlsprobe: unsupported STARTTLS protocol %q", t.StartTLS)}
		}
	}
	ip, err := resolve(ctx, o.Resolver, t.Host)
	if err != nil {
		return nil, classify(ctx, err, KindResolve)
	}
	s := &scanner{o: o, t: t, addr: joinHostPort(ip, t.Port), sem: make(chan struct{}, o.Concurrency)}
	if o.Rate > 0 {
		s.lim = &limiter{interval: time.Duration(float64(time.Second) / o.Rate), now: o.Now, sleep: o.Sleep}
	}
	s.sni = t.SNI
	if s.sni == "" && !isIP(t.Host) {
		s.sni = t.Host
	}
	s.res = &Result{
		Target: net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), Address: s.addr, SNI: s.sni, StartTLS: t.StartTLS,
		Extras: Extras{SecureRenegotiation: "n/a", FallbackSCSV: "n/a", Compression: "n/a"}, EarlyData: algo.Unknown,
	}
	// Reachability (and STARTTLS) check before any probing.
	c, err := s.dial(ctx)
	if err != nil {
		return nil, classify(ctx, fmt.Errorf("connect %s: %w", s.addr, err), KindConnect)
	}
	_ = c.Close()

	if err := s.run(ctx); err != nil {
		return nil, classify(ctx, err, KindNetwork)
	}
	s.res.Connections = s.connections()
	return s.res, nil
}

func isIP(h string) bool {
	_, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil
}

// resolve resolves the host once; every probe dials the same address (SPEC §10).
func resolve(ctx context.Context, r Resolver, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ip.Unmap(), nil
	}
	ips, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve %s: no addresses", host)
	}
	return ips[0].Unmap(), nil
}

func (s *scanner) random(n int) []byte {
	b := make([]byte, n)
	_, _ = io.ReadFull(s.o.Rand, b)
	return b
}

// name returns a probe name for -record captures. Names are deterministic: a repeated prefix
// (only ever used by sequential probes) gets a counter.
func (s *scanner) name(prefix string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names == nil {
		s.names = map[string]int{}
	}
	s.names[prefix]++
	if n := s.names[prefix]; n > 1 {
		return fmt.Sprintf("%s-%02d", prefix, n)
	}
	return prefix
}

func (s *scanner) note(format string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.res.Notes = append(s.res.Notes, fmt.Sprintf(format, a...))
}

// parallel runs fn for 0..n-1 and returns the first error. The connection semaphore bounds
// how many actually talk to the server at once.
func parallel(n int, fn func(i int) error) error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = fn(i)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (s *scanner) hello13(groups, suites []uint16) *ClientHello {
	return &ClientHello{
		Version: VersionTLS12, RecordVersion: VersionTLS10, Random: s.random(32), SessionID: s.random(32),
		Suites: suites, ServerName: s.sni, Groups: groups, KeyShare: true,
		SupportedVersions: []uint16{VersionTLS13}, SigAlgs: DefaultSignatureSchemes, Pad: true,
	}
}

func (s *scanner) helloLegacy(v uint16, suites, groups []uint16) *ClientHello {
	ch := &ClientHello{
		Version: v, RecordVersion: VersionTLS10, Random: s.random(32), Suites: suites,
		ServerName: s.sni, Groups: groups, Legacy: true, Pad: true,
	}
	if v == VersionSSL3 {
		ch.RecordVersion = VersionSSL3
	}
	if v >= VersionTLS12 {
		ch.SigAlgs = DefaultSignatureSchemes
	}
	return ch
}

// suitesFor returns the offerable suite codes for a protocol version.
func (s *scanner) suitesFor(v uint16) []uint16 {
	var out []uint16
	for _, su := range s.o.Rules.Suites() {
		if !su.Offer {
			continue
		}
		if v == VersionTLS13 {
			if su.TLS13 {
				out = append(out, su.Code)
			}
			continue
		}
		if su.TLS13 || (su.TLS12Only && v < VersionTLS12) {
			continue
		}
		out = append(out, su.Code)
	}
	return out
}

func (s *scanner) allTLS13Groups() []uint16 {
	var out []uint16
	for _, g := range s.o.Rules.TLSGroups {
		out = append(out, g.Code)
	}
	return out
}

func legacyGroupCodes(withFFDHE bool) []uint16 {
	// Strong curves first, so a server following the client's order picks a common one.
	out := []uint16{29, 23, 24, 25, 30}
	for _, c := range legacyCurves {
		if !slices.Contains(out, c.Code) {
			out = append(out, c.Code)
		}
	}
	if withFFDHE {
		out = append(out, ffdheGroups...)
	}
	return out
}

func suiteKexOf(rl *rules.Rules, code uint16) string {
	if su, ok := rl.SuiteByCode(code); ok {
		return su.Kex
	}
	return ""
}

func (s *scanner) suiteInfo(code uint16) SuiteInfo {
	su, ok := s.o.Rules.SuiteByCode(code)
	if !ok {
		return SuiteInfo{Code: code, Name: fmt.Sprintf("unknown (0x%04X)", code), Kex: "unknown", Cipher: "unknown"}
	}
	return SuiteInfo{Code: code, Name: su.Name, Kex: su.Kex, Cipher: su.Cipher}
}

// Suites per hello when enumerating, and after a server rejected a hello with every suite.
const (
	legacyChunk     = 128
	intolerantChunk = 32
)

func chunks(in []uint16, n int) [][]uint16 {
	var out [][]uint16
	for len(in) > n {
		out = append(out, in[:n:n])
		in = in[n:]
	}
	if len(in) > 0 {
		out = append(out, in)
	}
	return out
}

func remove(list []uint16, v uint16) []uint16 {
	return slices.DeleteFunc(slices.Clone(list), func(x uint16) bool { return x == v })
}

func (s *scanner) run(ctx context.Context) error {
	r := s.res
	legacyVersions := []uint16{VersionTLS12, VersionTLS11, VersionTLS10, VersionSSL3}
	legacy := make([][]legacyFlight, len(legacyVersions))
	var tls13 bool
	var sslv2 *SSLv2ServerHello

	err := parallel(len(legacyVersions)+2, func(i int) error {
		var err error
		switch {
		case i < len(legacyVersions):
			legacy[i], err = s.enumerateLegacy(ctx, legacyVersions[i])
		case i == len(legacyVersions):
			tls13, err = s.detectTLS13(ctx)
		default:
			sslv2, err = s.probeSSLv2(ctx)
		}
		return err
	})
	if err != nil {
		return err
	}

	r.Protocols = []Protocol{{ID: algo.SSL2, Supported: sslv2 != nil}}
	for i := len(legacyVersions) - 1; i >= 0; i-- {
		r.Protocols = append(r.Protocols, Protocol{ID: ProtocolID(legacyVersions[i]), Supported: len(legacy[i]) > 0})
	}
	r.Protocols = append(r.Protocols, Protocol{ID: algo.TLS13, Supported: tls13})
	if sslv2 != nil {
		for _, spec := range sslv2.CipherSpecs {
			if c, ok := sslv2Ciphers[spec]; ok && !slices.Contains(r.SSLv2Ciphers, c) {
				r.SSLv2Ciphers = append(r.SSLv2Ciphers, c)
			}
		}
	}

	if tls13 {
		if err := s.enumerateTLS13(ctx); err != nil {
			return err
		}
	}
	for i, flights := range legacy {
		if len(flights) == 0 {
			continue
		}
		ps := ProtocolSuites{Protocol: ProtocolID(legacyVersions[i])}
		for _, f := range flights {
			ps.Suites = append(ps.Suites, s.suiteInfo(f.resp.SH.Suite))
		}
		r.Suites = append(r.Suites, ps)
	}

	// Key exchange details and extras use the highest legacy protocol the server accepts.
	var top []legacyFlight
	var topVersion uint16
	for i, flights := range legacy {
		if len(flights) > 0 {
			top, topVersion = flights, legacyVersions[i]
			break
		}
	}
	if top != nil {
		s.legacyKeyDetails(top)
		if err := s.legacyCurves(ctx, topVersion, top); err != nil {
			return err
		}
		if err := s.legacyDH(ctx, topVersion, top); err != nil {
			return err
		}
		first := top[0].resp.SH
		r.Extras.SecureRenegotiation = yesNo(first.SecureRenegotiation)
		r.Extras.Compression = yesNo(first.Compression != 0)
	}
	if err := s.fallbackSCSV(ctx, tls13, legacyVersions, legacy); err != nil {
		return err
	}
	return s.collectChain(ctx, tls13, top)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// enumerateLegacy finds every suite accepted for one TLS 1.2-or-earlier version: offer the
// candidates, record the server's choice, remove it and repeat (SPEC §8.1).
func (s *scanner) enumerateLegacy(ctx context.Context, v uint16) ([]legacyFlight, error) {
	cands := s.suitesFor(v)
	groups := legacyGroupCodes(true)
	prefix := strings.ReplaceAll(ProtocolID(v), ".", "")
	accept := func(resp *response, offered []uint16) bool {
		return resp.accepted() && !resp.SH.HRR && resp.SH.Version == v && slices.Contains(offered, resp.SH.Suite)
	}
	// Detection: every candidate in one hello, compression offered so the server's choice shows.
	ch := s.helloLegacy(v, cands, groups)
	ch.Compression = []uint8{1, 0}
	resp, err := s.exchange(ctx, s.name(prefix+"-detect"), ch, true)
	if err != nil {
		return nil, err
	}
	var flights []legacyFlight
	chunk := legacyChunk
	if !accept(resp, cands) && (resp.Err != nil || (resp.Alert != nil && resp.Alert.Description != AlertProtocolVersion)) {
		// Some servers reject long hellos: retry in smaller chunks before concluding, and keep
		// that size for the enumeration.
		chunk = intolerantChunk
		for _, part := range chunks(cands, chunk) {
			if resp, err = s.exchange(ctx, s.name(prefix+"-detect"), s.helloLegacy(v, part, groups), true); err != nil {
				return nil, err
			}
			if accept(resp, part) {
				break
			}
		}
	}
	if !accept(resp, cands) {
		return nil, nil
	}
	flights = append(flights, legacyFlight{version: v, resp: resp})
	remaining := remove(cands, resp.SH.Suite)
	for _, part := range chunks(remaining, chunk) {
		for len(part) > 0 {
			resp, err := s.exchange(ctx, s.name(prefix+"-enum"), s.helloLegacy(v, part, groups), true)
			if err != nil {
				return nil, err
			}
			if !accept(resp, part) {
				break
			}
			flights = append(flights, legacyFlight{version: v, resp: resp})
			part = remove(part, resp.SH.Suite)
		}
	}
	return flights, nil
}

// detectTLS13 offers TLS 1.3 only, every group, with an empty key_share.
func (s *scanner) detectTLS13(ctx context.Context) (bool, error) {
	resp, err := s.exchange(ctx, s.name("tls13-detect"), s.hello13(s.allTLS13Groups(), s.suitesFor(VersionTLS13)), false)
	if err != nil {
		return false, err
	}
	if resp.accepted() && resp.SH.Version == VersionTLS13 {
		return true, nil
	}
	if resp.Err != nil {
		// No answer to an empty key_share: try a real handshake before concluding (SPEC §8.1).
		hs, err := s.handshake(ctx, goCurves(s.o.Rules, nil), VersionTLS13, VersionTLS13)
		if err != nil {
			return false, err
		}
		if hs != nil {
			s.note("TLS 1.3 detected only by a full handshake: the server did not answer an empty key_share.")
			return true, nil
		}
	}
	return false, nil
}

// enumerateTLS13 finds accepted groups (one per hello, empty key_share, HRR names the group),
// the server's group preference and the accepted TLS 1.3 suites (the HRR names the suite).
func (s *scanner) enumerateTLS13(ctx context.Context) error {
	groups := s.o.Rules.TLSGroups
	suites := s.suitesFor(VersionTLS13)
	found := make([]*Group, len(groups))
	err := parallel(len(groups), func(i int) error {
		g := groups[i]
		resp, err := s.exchange(ctx, s.name(fmt.Sprintf("tls13-group-%04x", g.Code)), s.hello13([]uint16{g.Code}, suites), false)
		if err != nil {
			return err
		}
		switch {
		case resp.accepted() && resp.SH.HRR && resp.SH.HasGroup && resp.SH.Group == g.Code:
			found[i] = &Group{Code: g.Code, Name: g.Name, Via: "hrr", Recognised: true}
		case resp.Alert != nil:
			// refused
		default:
			// Misbehaving server: no HRR and no alert. Fall back to crypto/tls where Go has the group.
			cs := goCurves(s.o.Rules, []string{g.Name})
			if len(cs) == 0 {
				s.note("Group %s: the server neither sent a HelloRetryRequest nor an alert; not counted as accepted.", g.Name)
				return nil
			}
			hs, err := s.handshake(ctx, cs, VersionTLS13, VersionTLS13)
			if err != nil {
				return err
			}
			if hs != nil {
				found[i] = &Group{Code: g.Code, Name: g.Name, Via: "handshake", Recognised: true}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	var accepted []uint16
	for _, g := range found {
		if g != nil {
			s.res.Groups = append(s.res.Groups, *g)
			accepted = append(accepted, g.Code)
		}
	}
	if len(accepted) == 0 {
		s.note("TLS 1.3 is accepted, but no single group was: the probe could not enumerate groups.")
		return nil
	}
	pref, err := s.groupPreference(ctx, accepted, suites)
	if err != nil {
		return err
	}
	s.res.GroupPreference = pref
	prefCode := accepted[0]
	if g, ok := s.o.Rules.Group(pref.Selected); ok {
		prefCode = g.Code
	}
	ok13 := make([]bool, len(suites))
	err = parallel(len(suites), func(i int) error {
		resp, err := s.exchange(ctx, s.name(fmt.Sprintf("tls13-suite-%04x", suites[i])), s.hello13([]uint16{prefCode}, suites[i:i+1]), false)
		if err != nil {
			return err
		}
		ok13[i] = resp.accepted() && resp.SH.Version == VersionTLS13 && resp.SH.Suite == suites[i]
		return nil
	})
	if err != nil {
		return err
	}
	ps := ProtocolSuites{Protocol: algo.TLS13}
	for i, ok := range ok13 {
		if ok {
			ps.Suites = append(ps.Suites, s.suiteInfo(suites[i]))
		}
	}
	if len(ps.Suites) > 0 {
		s.res.Suites = append(s.res.Suites, ps)
	}
	return nil
}

// groupPreference offers every accepted group in two orders (SPEC §8.1 "server preference").
func (s *scanner) groupPreference(ctx context.Context, accepted, suites []uint16) (*GroupPreference, error) {
	name := func(code uint16) string {
		if g, ok := s.o.Rules.GroupByCode(code); ok {
			return g.Name
		}
		return fmt.Sprintf("0x%04x", code)
	}
	if len(accepted) == 1 {
		return &GroupPreference{Selected: name(accepted[0]), Order: "n/a"}, nil
	}
	pick := func(order []uint16, tag string) (uint16, error) {
		resp, err := s.exchange(ctx, s.name("tls13-pref-"+tag), s.hello13(order, suites), false)
		if err != nil || !resp.accepted() || !resp.SH.HasGroup {
			return 0, err
		}
		return resp.SH.Group, nil
	}
	fwd, err := pick(accepted, "fwd")
	if err != nil {
		return nil, err
	}
	rev := slices.Clone(accepted)
	slices.Reverse(rev)
	back, err := pick(rev, "rev")
	if err != nil {
		return nil, err
	}
	switch {
	case fwd == 0:
		return &GroupPreference{Selected: name(accepted[0]), Order: "unknown"}, nil
	case fwd == back:
		return &GroupPreference{Selected: name(fwd), Order: "server"}, nil
	}
	return &GroupPreference{Selected: name(fwd), Order: "client"}, nil
}

// legacyKeyDetails reads RSA key transport size and static (EC)DH from accepted suites' certificates.
func (s *scanner) legacyKeyDetails(flights []legacyFlight) {
	for _, f := range flights {
		kex := suiteKexOf(s.o.Rules, f.resp.SH.Suite)
		if len(f.resp.Certs) == 0 {
			continue
		}
		c, err := certs.Parse(f.resp.Certs[0], s.o.Rules)
		if err != nil {
			continue
		}
		switch kex {
		case rules.SuiteKexRSA:
			if c.Key.Family == algo.FamilyRSA && c.Key.Bits > 0 {
				s.res.RSAKeyTransportBits = c.Key.Bits
			}
		case rules.SuiteKexECDH:
			s.res.StaticECDHCurve = curveGroupName(c.Key.Curve)
		case rules.SuiteKexDH:
			s.res.StaticDH = true
			s.note("Static DH suites are accepted; their DH key size is not assessed.")
		}
	}
}

func curveGroupName(curve string) string {
	switch curve {
	case "P-256":
		return "secp256r1"
	case "P-384":
		return "secp384r1"
	case "P-521":
		return "secp521r1"
	}
	return ""
}

func (s *scanner) suitesWithKex(flights []legacyFlight, kinds ...string) []uint16 {
	var out []uint16
	for _, f := range flights {
		if slices.Contains(kinds, suiteKexOf(s.o.Rules, f.resp.SH.Suite)) {
			out = append(out, f.resp.SH.Suite)
		}
	}
	return out
}

// legacyCurves offers each curve alone with the accepted ECDHE suites and reads the curve from
// ServerKeyExchange (SPEC §8.1 "TLS 1.2 key exchange").
func (s *scanner) legacyCurves(ctx context.Context, v uint16, flights []legacyFlight) error {
	ec := s.suitesWithKex(flights, rules.SuiteKexECDHE, rules.SuiteKexECDHAnon)
	if len(ec) == 0 {
		return nil
	}
	seen := make([]*Group, len(legacyCurves))
	explicit := make([]bool, len(legacyCurves))
	err := parallel(len(legacyCurves), func(i int) error {
		code := legacyCurves[i].Code
		resp, err := s.exchange(ctx, s.name(fmt.Sprintf("%s-curve-%04x", strings.ReplaceAll(ProtocolID(v), ".", ""), code)), s.helloLegacy(v, ec, []uint16{code}), true)
		if err != nil || !resp.accepted() || resp.SKE == nil {
			return err
		}
		if resp.SKE.CurveType != 3 {
			explicit[i] = true
			return nil
		}
		name := legacyCurveName(resp.SKE.Curve)
		if name == "" {
			name = fmt.Sprintf("curve 0x%04x", resp.SKE.Curve)
		}
		_, known := s.o.Rules.GroupByCode(resp.SKE.Curve)
		seen[i] = &Group{Code: resp.SKE.Curve, Name: name, Via: "server_key_exchange", Recognised: known}
		return nil
	})
	if err != nil {
		return err
	}
	for _, g := range seen {
		if g != nil && !slices.ContainsFunc(s.res.Curves, func(x Group) bool { return x.Code == g.Code }) {
			s.res.Curves = append(s.res.Curves, *g)
		}
	}
	if slices.Contains(explicit, true) {
		s.res.Curves = append(s.res.Curves, Group{Name: "explicit curve parameters", Via: "server_key_exchange"})
	}
	slices.SortFunc(s.res.Curves, func(a, b Group) int { return int(a.Code) - int(b.Code) })
	return nil
}

// legacyDH reads the DH group the server uses by default and for each RFC 7919 group offered,
// and identifies RFC 5114 fixed-subgroup primes (SPEC §8.1; rating guide §3.3).
func (s *scanner) legacyDH(ctx context.Context, v uint16, flights []legacyFlight) error {
	dh := s.suitesWithKex(flights, rules.SuiteKexDHE, rules.SuiteKexDHAnon, rules.SuiteKexDHEExport, rules.SuiteKexDHAnonExport)
	if len(dh) == 0 {
		return nil
	}
	offers := [][]uint16{legacyGroupCodes(false)}
	for _, g := range ffdheGroups {
		offers = append(offers, []uint16{g})
	}
	primes := make([][]byte, len(offers))
	prefix := strings.ReplaceAll(ProtocolID(v), ".", "")
	err := parallel(len(offers), func(i int) error {
		tag := "default"
		if i > 0 {
			tag = fmt.Sprintf("%04x", offers[i][0])
		}
		resp, err := s.exchange(ctx, s.name(prefix+"-dh-"+tag), s.helloLegacy(v, dh, offers[i]), true)
		if err != nil || !resp.accepted() || resp.SKE == nil {
			return err
		}
		primes[i] = resp.SKE.P
		return nil
	})
	if err != nil {
		return err
	}
	for _, p := range primes {
		if p == nil {
			continue
		}
		d := s.classifyDH(new(big.Int).SetBytes(p))
		if !slices.Contains(s.res.DH, d) {
			s.res.DH = append(s.res.DH, d)
		}
	}
	return nil
}

func (s *scanner) classifyDH(p *big.Int) DHParams {
	d := DHParams{Bits: p.BitLen(), Kind: "dhe"}
	if g, ok := s.o.Rules.DHGroupByPrime(p); ok {
		d.Name, d.Kind, d.IKEGroup = g.Name, g.Kind, g.IKEGroup
	}
	return d
}

// fallbackSCSV offers the second-highest version with TLS_FALLBACK_SCSV (RFC 7507).
func (s *scanner) fallbackSCSV(ctx context.Context, tls13 bool, versions []uint16, legacy [][]legacyFlight) error {
	var supported []uint16
	if tls13 {
		supported = append(supported, VersionTLS13)
	}
	for i, v := range versions {
		if len(legacy[i]) > 0 {
			supported = append(supported, v)
		}
	}
	if len(supported) < 2 {
		return nil
	}
	lower := supported[1]
	idx := slices.Index(versions, lower)
	suites := append([]uint16{legacy[idx][0].resp.SH.Suite}, suiteFallbackSCSV)
	resp, err := s.exchange(ctx, s.name("fallback-scsv"), s.helloLegacy(lower, suites, legacyGroupCodes(true)), false)
	if err != nil {
		return err
	}
	switch {
	case resp.Alert != nil && resp.Alert.Description == AlertInappropriateFallbck:
		s.res.Extras.FallbackSCSV = "yes"
	case resp.accepted():
		s.res.Extras.FallbackSCSV = "no"
	default:
		s.res.Extras.FallbackSCSV = "unknown"
	}
	return nil
}

// probeSSLv2 sends an SSL 2.0 CLIENT-HELLO.
func (s *scanner) probeSSLv2(ctx context.Context) (*SSLv2ServerHello, error) {
	c, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	name := s.name("sslv2")
	var capture *bytes.Buffer
	if s.o.Record != nil {
		capture = &bytes.Buffer{}
		defer func() { s.o.Record(name, capture.Bytes()) }()
	}
	var challenge [sslv2ChallengeLen]byte
	copy(challenge[:], s.random(sslv2ChallengeLen))
	if _, err := c.Write(sslv2ClientHelloRecord(challenge)); err != nil {
		return nil, nil
	}
	msg, err := readSSLv2Record(&recordReader{r: teeReader{r: c, buf: capture}})
	if err != nil {
		return nil, nil
	}
	sh, err := ParseSSLv2ServerHello(msg)
	if err != nil || sh.Version != VersionSSL2 || len(sh.CipherSpecs) == 0 {
		return nil, nil
	}
	return sh, nil
}
