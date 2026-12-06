package ssrf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeResolver answers from a table keyed by the exact name it is asked for, so a test fails if
// the guard does not resolve the absolute name. It records every lookup.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][]string // absolute name -> addresses
	errs    map[string]error
	asked   []string
	// seq, when set, answers each successive lookup with the next entry (DNS rebinding).
	seq [][]string
}

func (r *fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, network+" "+host)
	if err := r.errs[host]; err != nil {
		return nil, err
	}
	list := r.answers[host]
	if r.seq != nil {
		list = r.seq[min(len(r.asked)-1, len(r.seq)-1)]
	}
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

func (r *fakeResolver) lookups() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.asked...)
}

func nxdomain(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, Server: "192.0.2.53:53", IsNotFound: true}
}

// testResolver is the DNS used by the guard tests.
func testResolver() *fakeResolver {
	return &fakeResolver{
		answers: map[string][]string{
			"www.example.com.":          {"8.8.8.8"},
			"v6.example.com.":           {"2606:4700:4700::1111"},
			"dual.example.com.":         {"8.8.8.8", "2606:4700:4700::1111"},
			"ours.example.net.":         {"1.1.1.1"},
			"sub.ours.example.net.":     {"1.1.1.1"},
			"badours.example.net.":      {"1.1.1.1"},
			"badexample.com.":           {"1.1.1.1"},
			"private.example.com.":      {"10.0.0.5"},
			"cgnat.example.com.":        {"100.64.0.5"},
			"ula.example.com.":          {"fd12:3456::1"},
			"loop.example.com.":         {"127.0.0.1"},
			"meta.example.com.":         {"169.254.169.254"},
			"mapped.example.com.":       {"::ffff:127.0.0.1"},
			"nat64.example.com.":        {"64:ff9b::a9fe:a9fe"},
			"sixtofour.example.com.":    {"2002:7f00:1::808:808"},
			"mixed.example.com.":        {"8.8.8.8", "127.0.0.1"},
			"mixedpriv.example.com.":    {"8.8.8.8", "10.0.0.5"},
			"cname.example.com.":        {"10.0.0.7"}, // the resolver follows CNAMEs; only the final addresses count
			"empty.example.com.":        {},
			"intranet.corp.example.":    {"10.20.0.1"},
			"ours-private.example.net.": {"10.0.0.9"},
			"zone.example.com.":         {"fe80::1%eth0"},
			"intranet.":                 {"10.20.0.2"}, // what a search domain would have expanded
		},
		errs: map[string]error{"nx.example.com.": nxdomain("nx.example.com.")},
	}
}

func newGuard(t *testing.T, c Config, r Resolver) *Guard {
	t.Helper()
	p, err := NewPolicy(c)
	require.NoError(t, err)
	return New(p, Options{Resolver: r, Dialer: failDialer{t}})
}

// failDialer fails the test if the guard dials anything (Vet never dials).
type failDialer struct{ t *testing.T }

func (d failDialer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	d.t.Errorf("unexpected dial %s %s", network, addr)
	return nil, errors.New("no network")
}

// assertRefused checks the reason, and that the user message holds no IP address while the
// audit detail does when one was involved (A2).
func assertRefused(t *testing.T, err error, want Reason, ips ...string) *RefusedError {
	t.Helper()
	var r *RefusedError
	require.ErrorAs(t, err, &r)
	assert.Equal(t, want, r.Reason, "%s | %s", r.Error(), r.Detail)
	assert.True(t, IsRefused(err))
	assert.True(t, r.RefusedByPolicy())
	for _, ip := range ips {
		assert.NotContains(t, r.Error(), ip, "user message")
		assert.Contains(t, r.Detail, ip, "audit detail")
	}
	assert.NotContains(t, r.Error(), "192.0.2.53", "resolver address in the user message")
	return r
}

func TestVet_Internal(t *testing.T) {
	t.Parallel()
	cfg := Config{Mode: Internal, AllowedTargets: "example.com, corp.example, 8.8.8.0/24, 2606:4700::/32, 10.20.0.0/16"}
	cases := []struct {
		host   string
		port   int
		want   Reason // "" = accepted
		addr   string
		detail []string
	}{
		{"www.example.com", 443, "", "8.8.8.8:443", nil},
		{"WWW.Example.COM.", 443, "", "8.8.8.8:443", nil},
		{"v6.example.com", 8443, "", "[2606:4700:4700::1111]:8443", nil},
		{"dual.example.com", 443, "", "8.8.8.8:443", nil},
		{"8.8.8.8", 443, "", "8.8.8.8:443", nil},
		{"::ffff:8.8.8.8", 443, "", "8.8.8.8:443", nil},
		{"[2606:4700:4700::1111]", 443, "", "[2606:4700:4700::1111]:443", nil},
		// ports
		{"www.example.com", 22, ReasonPort, "", nil},
		{"www.example.com", 80, ReasonPort, "", nil},
		{"www.example.com", 0, ReasonPort, "", nil},
		{"www.example.com", 70000, ReasonPort, "", nil},
		// allowlist: suffix boundaries, CIDRs, IP literals need a CIDR
		{"badexample.com", 443, ReasonNotAllowed, "", []string{"1.1.1.1"}},
		{"1.1.1.1", 443, ReasonNotAllowed, "", []string{"1.1.1.1"}},
		{"ours.example.net", 443, ReasonNotAllowed, "", []string{"1.1.1.1"}},
		// private: allowlisted, still refused without ALLOW_PRIVATE
		{"private.example.com", 443, ReasonPrivateAddr, "", []string{"10.0.0.5"}},
		{"cgnat.example.com", 443, ReasonPrivateAddr, "", []string{"100.64.0.5"}},
		{"ula.example.com", 443, ReasonPrivateAddr, "", []string{"fd12:3456::1"}},
		{"cname.example.com", 443, ReasonPrivateAddr, "", []string{"10.0.0.7"}},
		{"intranet.corp.example", 443, ReasonPrivateAddr, "", []string{"10.20.0.1"}},
		{"10.20.0.1", 443, ReasonPrivateAddr, "", []string{"10.20.0.1"}},
		// always blocked, even when the allowlist matches
		{"loop.example.com", 443, ReasonBlockedAddr, "", []string{"127.0.0.1"}},
		{"meta.example.com", 443, ReasonBlockedAddr, "", []string{"169.254.169.254"}},
		{"mapped.example.com", 443, ReasonBlockedAddr, "", []string{"127.0.0.1"}},
		{"nat64.example.com", 443, ReasonBlockedAddr, "", []string{"64:ff9b::a9fe:a9fe"}},
		{"sixtofour.example.com", 443, ReasonBlockedAddr, "", []string{"2002:7f00:1::808:808"}},
		{"zone.example.com", 443, ReasonBlockedAddr, "", nil},
		{"127.0.0.1", 443, ReasonBlockedAddr, "", []string{"127.0.0.1"}},
		{"::1", 443, ReasonBlockedAddr, "", []string{"::1"}},
		{"::ffff:127.0.0.1", 443, ReasonBlockedAddr, "", []string{"127.0.0.1"}},
		{"::ffff:7f00:1", 443, ReasonBlockedAddr, "", []string{"127.0.0.1"}},
		{"::127.0.0.1", 443, ReasonBlockedAddr, "", []string{"::7f00:1"}},
		// mixed answers: one bad answer rejects the target
		{"mixed.example.com", 443, ReasonBlockedAddr, "", []string{"127.0.0.1"}},
		{"mixedpriv.example.com", 443, ReasonPrivateAddr, "", []string{"10.0.0.5"}},
		// DNS failures
		{"nx.example.com", 443, ReasonDNS, "", nil},
		{"empty.example.com", 443, ReasonNoAddress, "", nil},
		// names always blocked
		{"localhost", 443, ReasonBlockedName, "", nil},
		{"LOCALHOST.", 443, ReasonBlockedName, "", nil},
		{"a.localhost", 443, ReasonBlockedName, "", nil},
		{"metadata", 443, ReasonBlockedName, "", nil},
		{"metadata.google.internal", 443, ReasonBlockedName, "", nil},
		{"anything.internal", 443, ReasonBlockedName, "", nil},
		// parser
		{"0x7f000001", 443, ReasonInvalidHost, "", nil},
		{"127.1", 443, ReasonInvalidHost, "", nil},
		{"fe80::1%eth0", 443, ReasonInvalidHost, "", nil},
	}
	for _, c := range cases {
		t.Run(c.host, func(t *testing.T) {
			t.Parallel()
			res := testResolver()
			g := newGuard(t, cfg, res)
			v, err := g.Vet(context.Background(), c.host, c.port)
			if c.want == "" {
				require.NoError(t, err)
				assert.Equal(t, c.addr, v.Addr.String())
				return
			}
			assert.Nil(t, v)
			assertRefused(t, err, c.want, c.detail...)
		})
	}
}

func TestVet_InternalAllowPrivate(t *testing.T) {
	t.Parallel()
	g := newGuard(t, Config{Mode: Internal, AllowedTargets: "example.com,10.20.0.0/16", AllowPrivate: true}, testResolver())
	for host, want := range map[string]string{
		"private.example.com": "10.0.0.5:443",
		"cgnat.example.com":   "100.64.0.5:443",
		"10.20.0.1":           "10.20.0.1:443",
	} {
		v, err := g.Vet(context.Background(), host, 443)
		require.NoError(t, err, host)
		assert.Equal(t, want, v.Addr.String())
	}
	// ALLOW_PRIVATE never unblocks the always-blocked table or embedded private addresses.
	for host, r := range map[string]Reason{
		"loop.example.com": ReasonBlockedAddr, "meta.example.com": ReasonBlockedAddr, "nat64.example.com": ReasonBlockedAddr,
		"10.0.0.5": ReasonNotAllowed, // literal outside the CIDRs
	} {
		_, err := g.Vet(context.Background(), host, 443)
		assertRefused(t, err, r)
	}
}

// "0.0.0.0/0,::/0" means any public address (G6).
func TestVet_InternalAnyPublic(t *testing.T) {
	t.Parallel()
	g := newGuard(t, Config{Mode: Internal, AllowedTargets: "0.0.0.0/0,::/0"}, testResolver())
	for _, h := range []string{"www.example.com", "v6.example.com", "ours.example.net", "1.1.1.1"} {
		_, err := g.Vet(context.Background(), h, 443)
		require.NoError(t, err, h)
	}
	_, err := g.Vet(context.Background(), "private.example.com", 443)
	assertRefused(t, err, ReasonPrivateAddr)
}

func TestVet_InternalDisabled(t *testing.T) {
	t.Parallel()
	res := testResolver()
	g := newGuard(t, Config{Mode: Internal}, res)
	_, err := g.Vet(context.Background(), "www.example.com", 443)
	assertRefused(t, err, ReasonDisabled)
	assert.Empty(t, res.lookups(), "no DNS query when scans are disabled")
}

// G21: NXDOMAIN, empty answers, private, blocked and mixed answers all give the same message.
func TestVet_PublicOneDNSMessage(t *testing.T) {
	t.Parallel()
	g := newGuard(t, Config{Mode: Public}, testResolver())
	hosts := []string{
		"nx.example.com", "empty.example.com", "private.example.com", "cgnat.example.com", "ula.example.com",
		"loop.example.com", "meta.example.com", "mapped.example.com", "nat64.example.com", "sixtofour.example.com",
		"mixed.example.com", "mixedpriv.example.com", "cname.example.com", "zone.example.com",
	}
	for _, h := range hosts {
		_, err := g.Vet(context.Background(), h, 443)
		r := assertRefused(t, err, ReasonUnresolvable)
		assert.Equal(t, NotResolvableMessage, r.Error(), h)
	}
}

func TestVet_Public(t *testing.T) {
	t.Parallel()
	g := newGuard(t, Config{Mode: Public, AllowedPorts: "8443"}, testResolver())
	ok := map[string]string{"www.example.com": "8.8.8.8:443", "v6.example.com": "[2606:4700:4700::1111]:443", "ours.example.net": "1.1.1.1:443"}
	for h, want := range ok {
		v, err := g.Vet(context.Background(), h, 443)
		require.NoError(t, err, h)
		assert.Equal(t, want, v.Addr.String())
	}
	_, err := g.Vet(context.Background(), "www.example.com", 8443)
	require.NoError(t, err)

	refused := []struct {
		host string
		port int
		want Reason
	}{
		// IP literals in every form
		{"8.8.8.8", 443, ReasonIPLiteral}, {"127.0.0.1", 443, ReasonIPLiteral}, {"[2606:4700:4700::1111]", 443, ReasonIPLiteral},
		{"::ffff:8.8.8.8", 443, ReasonIPLiteral}, {"2606:4700:4700::1111", 443, ReasonIPLiteral},
		{"2130706433", 443, ReasonInvalidHost}, {"0x08080808", 443, ReasonInvalidHost}, {"8.8.8.8.", 443, ReasonInvalidHost},
		// single-label and special-use names (G20)
		{"intranet", 443, ReasonSpecialName}, {"intranet.", 443, ReasonSpecialName},
		{"printer.local", 443, ReasonSpecialName}, {"x.test", 443, ReasonSpecialName}, {"x.example", 443, ReasonSpecialName},
		{"x.invalid", 443, ReasonSpecialName}, {"x.onion", 443, ReasonSpecialName}, {"x.alt", 443, ReasonSpecialName},
		{"router.home.arpa", 443, ReasonSpecialName}, {"1.0.0.127.in-addr.arpa", 443, ReasonSpecialName},
		{"localhost", 443, ReasonBlockedName}, {"a.b.internal", 443, ReasonBlockedName},
		// ports
		{"www.example.com", 22, ReasonPort}, {"www.example.com", 465, ReasonPort},
	}
	for _, c := range refused {
		_, err := g.Vet(context.Background(), c.host, c.port)
		assertRefused(t, err, c.want)
	}
}

// G17: in public mode the allowlist is an extra restriction (owner's answer, D-090).
func TestVet_PublicAllowlistRestricts(t *testing.T) {
	t.Parallel()
	g := newGuard(t, Config{Mode: Public, AllowedTargets: "ours.example.net"}, testResolver())
	require.True(t, g.Policy().Restricted())
	for _, h := range []string{"ours.example.net", "sub.ours.example.net"} {
		_, err := g.Vet(context.Background(), h, 443)
		require.NoError(t, err, "allowed own domain %s", h)
	}
	for _, h := range []string{"www.example.com", "badours.example.net"} {
		_, err := g.Vet(context.Background(), h, 443)
		r := assertRefused(t, err, ReasonNotAllowed)
		assert.Equal(t, "Scans are currently limited to selected domains.", r.Error())
	}
	_, err := g.Vet(context.Background(), "ours-private.example.net", 443)
	assertRefused(t, err, ReasonNotAllowed) // not under ours.example.net: refused before DNS
	g = newGuard(t, Config{Mode: Public, AllowedTargets: "example.net"}, testResolver())
	_, err = g.Vet(context.Background(), "ours-private.example.net", 443)
	assertRefused(t, err, ReasonUnresolvable, "10.0.0.9") // allowlisted, private address: still refused
}

// Absolute resolution in both modes (review L1, D-093): the resolver is asked for "name.", so
// search domains cannot turn a typed name into an internal one. The lookup happens once.
func TestVet_ResolvesAbsoluteNameOnce(t *testing.T) {
	t.Parallel()
	for _, m := range []Mode{Internal, Public} {
		cfg := Config{Mode: m, AllowedTargets: "example.com"}
		res := testResolver()
		_, err := newGuard(t, cfg, res).Vet(context.Background(), "WWW.example.com.", 443)
		require.NoError(t, err)
		assert.Equal(t, []string{"ip www.example.com."}, res.lookups(), m)
	}
}

// DNS rebinding: Vet resolves once and pins the first answer. A later lookup that would return
// loopback is never made, and the pinned dialer refuses any other address.
func TestVet_RebindingPinsTheFirstAnswer(t *testing.T) {
	t.Parallel()
	res := &fakeResolver{seq: [][]string{{"8.8.8.8"}, {"127.0.0.1"}}}
	p, err := NewPolicy(Config{Mode: Public})
	require.NoError(t, err)
	rec := &recordDialer{}
	g := New(p, Options{Resolver: res, Dialer: rec})
	v, err := g.Vet(context.Background(), "rebind.example.com", 443)
	require.NoError(t, err)
	require.Len(t, res.lookups(), 1)
	d := g.Dialer(v)
	_, err = d.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	assertRefused(t, err, ReasonPinned, "127.0.0.1")
	_, err = d.DialContext(context.Background(), "tcp", "8.8.8.8:443")
	require.NoError(t, err)
	assert.Equal(t, []string{"tcp 8.8.8.8:443"}, rec.all())
	assert.Len(t, res.lookups(), 1, "dialing does not resolve")
}

type recordDialer struct {
	mu    sync.Mutex
	dials []string
}

func (d *recordDialer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, network+" "+addr)
	d.mu.Unlock()
	c, s := net.Pipe()
	_ = s.Close()
	return c, nil
}

func (d *recordDialer) all() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

func TestPinnedDialer(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "0.0.0.0/0,::/0"})
	require.NoError(t, err)
	rec := &recordDialer{}
	g := New(p, Options{Resolver: testResolver(), Dialer: rec})
	v4 := &Vetted{Addr: netip.MustParseAddrPort("8.8.8.8:443")}
	v6 := &Vetted{Addr: netip.MustParseAddrPort("[2606:4700:4700::1111]:443")}
	for _, c := range []struct {
		v                *Vetted
		network, address string
	}{
		{v4, "tcp", "8.8.8.8:443"}, {v4, "tcp", "[::ffff:8.8.8.8]:443"}, {v6, "tcp", "[2606:4700:4700::1111]:443"},
	} {
		_, err := g.Dialer(c.v).DialContext(context.Background(), c.network, c.address)
		require.NoError(t, err, c.address)
	}
	assert.Equal(t, []string{"tcp 8.8.8.8:443", "tcp 8.8.8.8:443", "tcp [2606:4700:4700::1111]:443"}, rec.all())
	for _, c := range []struct{ network, address string }{
		{"tcp", "8.8.8.8:444"}, {"tcp", "8.8.4.4:443"}, {"udp", "8.8.8.8:443"}, {"tcp4", "8.8.8.8:443"},
		{"tcp", "dns.google:443"}, {"tcp", "8.8.8.8"}, {"tcp", "127.0.0.1:443"},
	} {
		_, err := g.Dialer(v4).DialContext(context.Background(), c.network, c.address)
		assertRefused(t, err, ReasonPinned)
	}
	// Defence in depth: a Vetted that names a blocked address is refused at dial time.
	_, err = g.Dialer(&Vetted{Addr: netip.MustParseAddrPort("127.0.0.1:443")}).DialContext(context.Background(), "tcp", "127.0.0.1:443")
	assertRefused(t, err, ReasonBlockedAddr, "127.0.0.1")
	assert.Len(t, rec.all(), 3)
}

// Review M5: the probe target carries the vetted IP literal as Host and the typed name as SNI.
func TestVetted_ProbeTarget(t *testing.T) {
	t.Parallel()
	g := newGuard(t, Config{Mode: Internal, AllowedTargets: "example.com,8.8.8.0/24"}, testResolver())
	v, err := g.Vet(context.Background(), "WWW.example.com.", 443)
	require.NoError(t, err)
	pt := v.ProbeTarget("", "")
	assert.Equal(t, "8.8.8.8", pt.Host)
	assert.Equal(t, 443, pt.Port)
	assert.Equal(t, "www.example.com", pt.SNI)
	pt = v.ProbeTarget("other.example.com", "smtp")
	assert.Equal(t, "other.example.com", pt.SNI)
	assert.Equal(t, "smtp", pt.StartTLS)
	v, err = g.Vet(context.Background(), "8.8.8.8", 443)
	require.NoError(t, err)
	assert.Empty(t, v.ProbeTarget("", "").SNI, "no SNI for an IP literal")
}

func TestCheckTarget(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(Config{Mode: Public})
	require.NoError(t, err)
	res := testResolver()
	optOut := refuse(ReasonTargetCheck, "The owner of this host has asked not to be scanned.", "opt-out")
	g := New(p, Options{Resolver: res, TargetCheck: func(_ context.Context, h Host, port int) error {
		if h.Name == "www.example.com" && port == 443 {
			return optOut
		}
		return nil
	}})
	_, err = g.CheckTarget(context.Background(), "WWW.example.com", 443)
	assert.Same(t, optOut, err, "the hook sees the normalised name")
	h, err := g.CheckTarget(context.Background(), "www.example.com.", 8443)
	require.NoError(t, err)
	assert.Equal(t, "www.example.com", h.Name)
	_, err = g.CheckTarget(context.Background(), "0x7f000001", 443)
	assertRefused(t, err, ReasonInvalidHost)
	assert.Empty(t, res.lookups(), "no DNS query")
	_, err = g.Vet(context.Background(), "www.example.com", 443)
	require.NoError(t, err, "Vet is the address policy only; the server runs CheckTarget first")
	_, err = New(p, Options{Resolver: res}).CheckTarget(context.Background(), "www.example.com", 443)
	require.NoError(t, err, "no hook")
}

func TestVet_ResolverCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := &fakeResolver{errs: map[string]error{"www.example.com.": context.Canceled}}
	_, err := newGuard(t, Config{Mode: Public}, res).Vet(ctx, "www.example.com", 443)
	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, IsRefused(err))
}

// Messages never carry an address, a resolver or the DNS error text (A2, review M2/M3).
func TestVet_MessagesHoldNoAddresses(t *testing.T) {
	t.Parallel()
	for _, m := range []Mode{Internal, Public} {
		g := newGuard(t, Config{Mode: m, AllowedTargets: "example.com"}, testResolver())
		for _, h := range []string{"nx.example.com", "loop.example.com", "private.example.com", "mixed.example.com", "nat64.example.com"} {
			_, err := g.Vet(context.Background(), h, 443)
			require.Error(t, err)
			msg := err.Error()
			for _, leak := range []string{"127.", "10.", "169.254", "64:ff9b", "no such host", ":53", "."} {
				if leak == "." {
					assert.True(t, strings.HasSuffix(msg, "."), "messages are sentences: %q", msg)
					continue
				}
				assert.NotContains(t, msg, leak, "%s %s", m, h)
			}
		}
	}
}
