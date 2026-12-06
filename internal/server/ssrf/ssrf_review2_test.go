package ssrf

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// SSRF review 2 (2026-12-05), after the guard of D-093 existed. Tests that prove a property pass;
// tests that prove a finding are skipped with the finding's ID until it is fixed.

// --- Host encodings ------------------------------------------------------------------------

// Every non-canonical IPv4 form, IPv4 in IPv6, zones, trailing dots, non-ASCII look-alikes and
// overlong labels: refused in both modes before any DNS query, or (canonical IPv6 literals that
// carry IPv4) refused by the address tables. Nothing is ever dialed.
func TestReview2_VetEncodingsNeverResolveOrPass(t *testing.T) {
	t.Parallel()
	inputs := []string{
		// decimal, octal, hex, short, mixed, leading zeros (127.0.0.1 and 169.254.169.254)
		"2130706433", "2852039166", "4294967295", "017700000001", "0177.0000.0000.0001", "0251.0376.0251.0376",
		"0x7f.0x0.0x0.0x1", "0xA9.0xFE.0xA9.0xFE", "0xa9fea9fe", "0XA9FEA9FE", "0x7f.1", "127.1", "169.254.43518",
		"0x7f.0.1", "127.000.000.001", "0127.0.0.1", "127.0.0.01", "0x7f.0.0.01", "1.0x2.3.4", "00000127.0.0.1",
		"127.0.0.1.", "169.254.169.254.", "127.0.0.1..", "0.0.0.0", "0", "0.", "0x0", "0x", "::", "[::]",
		// IPv4-mapped, IPv4-compatible, SIIT, NAT64 (well-known and local-use), 6to4, Teredo
		"::ffff:127.0.0.1", "[::ffff:169.254.169.254]", "::ffff:a9fe:a9fe", "[::FFFF:7F00:1]", "::127.0.0.1",
		"::a9fe:a9fe", "::ffff:0:a9fe:a9fe", "64:ff9b::a9fe:a9fe", "64:ff9b::127.0.0.1", "64:ff9b::a00:1",
		"64:ff9b:1::a9fe:a9fe", "2002:a9fe:a9fe::1", "2002:7f00:1::", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"[2001::a9fe:a9fe]", "fe80::1", "[fe80::a9fe:a9fe]", "fd00:ec2::254", "ff02::1", "::1", "0:0:0:0:0:0:0:1",
		// zones, encodings, ports, userinfo
		"fe80::1%eth0", "[fe80::1%25eth0]", "::1%lo0", "127.0.0.1%00", "127%2e0%2e0%2e1", "127.0.0.1:443",
		"[::1]:443", "a@127.0.0.1", "127.0.0.1#.example.com", "127.0.0.1/.example.com", "127.0.0.1\\x",
		// look-alikes and IDN: never normalised (fullwidth, circled digits, ideographic dot, Unicode dots)
		"１２７.０.０.１", "①②⑦.⓪.⓪.①", "127。0。0。1", "127．0．0．1", "ｌｏｃａｌｈｏｓｔ", "LOCALHOST", "Localhost.",
		"localhost..", "a.LOCALHOST", "METADATA", "Metadata.Google.Internal.", "x.INTERNAL", "ⓛocalhost",
		// overlong labels and names
		strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 127) + "com", strings.Repeat("a", 300),
		// whitespace and control characters
		" 127.0.0.1", "127.0.0.1 ", "127.0.0.1\n", "127.0.0.1\x00", "\t127.0.0.1",
	}
	for _, m := range []Mode{Internal, Public} {
		res := &fakeResolver{answers: map[string][]string{}}
		cfg := Config{Mode: m}
		if m == Internal {
			cfg.AllowedTargets = "0.0.0.0/0,::/0"
			cfg.AllowPrivate = true // the widest internal policy: only the always-blocked rules remain
		}
		g := newGuard(t, cfg, res)
		for _, in := range inputs {
			v, err := g.Vet(context.Background(), in, 443)
			require.Error(t, err, "%s %q vetted to %v", m, in, v)
			var r *RefusedError
			require.ErrorAs(t, err, &r, "%s %q", m, in)
			assert.Contains(t, []Reason{ReasonInvalidHost, ReasonIPLiteral, ReasonBlockedAddr, ReasonBlockedName},
				r.Reason, "%s %q: %s", m, in, r.Detail)
			for _, leak := range []string{"127.", "169.254", "a9fe", "7f00"} {
				assert.NotContains(t, r.Error(), leak, "%s %q: user message", m, in)
			}
		}
		assert.Empty(t, res.lookups(), "%s: no input in this list may reach DNS", m)
	}
}

// Embedded IPv4 edge cases (NAT64 well-known prefix and 6to4): the unspecified, broadcast,
// multicast and provider metadata addresses are all blocked when embedded.
func TestReview2_EmbeddedEdges(t *testing.T) {
	t.Parallel()
	for _, a := range []string{
		"64:ff9b::", "64:ff9b::ffff:ffff", "64:ff9b::e000:1", "64:ff9b::6464:64c8", "64:ff9b::a83f:8110",
		"64:ff9b::c0a8:1", "64:ff9b::6440:1", "64:ff9b::c000:c0", "64:ff9b::7f00:1",
		"2002::", "2002:ffff:ffff::", "2002:e000:1::", "2002:6464:64c8::", "2002:a83f:8110::", "2002:c0a8:1::",
		"2002:6440:1::1", "2002:c000:c0::", "2002:a9fe:a9fe:ffff:ffff:ffff:ffff:ffff",
	} {
		assert.Equal(t, ClassBlocked, Classify(netip.MustParseAddr(a)).Class, a)
	}
}

// --- DNS rebinding and TOCTOU through the real probe ---------------------------------------

// localTLS is an in-process TLS listener on loopback (the only real sockets in these tests).
func localTLS(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rebind.example.com"},
		DNSNames: []string{"rebind.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					_, _ = io.Copy(io.Discard, tc)
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// mapDialer connects exactly one vetted address to a local listener and refuses everything
// else, recording every dial.
type mapDialer struct {
	from, to string
	mu       sync.Mutex
	dials    []string
}

func (d *mapDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, network+" "+addr)
	d.mu.Unlock()
	if network != "tcp" || addr != d.from {
		return nil, errors.New("test: not the vetted address")
	}
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", d.to)
}

func (d *mapDialer) all() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

// noLookup fails the test on any DNS query.
type noLookup struct{ t *testing.T }

func (n noLookup) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n.t.Errorf("unexpected DNS lookup of %q", host)
	return nil, errors.New("no DNS")
}

func probeOpts(d tlsprobe.Dialer, r tlsprobe.Resolver) tlsprobe.Options {
	return tlsprobe.Options{Rules: rules.MustLoad(), Dialer: d, Resolver: r, Rate: -1, Timeout: 3 * time.Second,
		TicketWindow: 200 * time.Millisecond, Concurrency: 4}
}

// The whole flow the server will wire (Vet, ProbeTarget, Scan with the pinned dialer): the name
// is resolved once by Vet; a rebinding resolver's second answer (loopback) is never asked for;
// every connection of the real probe (reachability, raw hellos, own TLS 1.3 handshake, crypto/tls
// fallback) goes to the vetted address over "tcp".
func TestReview2_ProbeThroughPinnedDialer(t *testing.T) {
	t.Parallel()
	res := &fakeResolver{seq: [][]string{{"8.8.8.8"}, {"127.0.0.1"}}}
	d := &mapDialer{from: "8.8.8.8:443", to: localTLS(t)}
	p, err := NewPolicy(Config{Mode: Public})
	require.NoError(t, err)
	g := New(p, Options{Resolver: res, Dialer: d})
	v, err := g.Vet(context.Background(), "Rebind.Example.com.", 443)
	require.NoError(t, err)
	pt := v.ProbeTarget("", "")
	r, err := tlsprobe.Scan(context.Background(), pt, probeOpts(g.Dialer(v), noLookup{t}))
	require.NoError(t, err)
	assert.Equal(t, "rebind.example.com", r.SNI)
	assert.Equal(t, "8.8.8.8:443", r.Address)
	assert.True(t, r.ChainCollected(), "the probe completed handshakes through the pinned dialer")
	dials := d.all()
	require.Greater(t, len(dials), 5)
	for _, x := range dials {
		require.Equal(t, "tcp 8.8.8.8:443", x)
	}
	assert.Len(t, res.lookups(), 1, "Vet resolved once; the probe never resolved")
}

// Defence in depth: if the server passed the name instead of ProbeTarget's IP literal, the probe
// would resolve again (rebinding to loopback), and the pinned dialer refuses before any socket.
func TestReview2_ProbeWithNameFailsClosed(t *testing.T) {
	t.Parallel()
	res := &fakeResolver{seq: [][]string{{"8.8.8.8"}, {"127.0.0.1"}}}
	d := &mapDialer{from: "8.8.8.8:443", to: "127.0.0.1:1"}
	p, err := NewPolicy(Config{Mode: Public})
	require.NoError(t, err)
	g := New(p, Options{Resolver: res, Dialer: d})
	v, err := g.Vet(context.Background(), "rebind.example.com", 443)
	require.NoError(t, err)
	_, err = tlsprobe.Scan(context.Background(), tlsprobe.Target{Host: "rebind.example.com", Port: 443}, probeOpts(g.Dialer(v), res))
	require.Error(t, err)
	assert.True(t, IsRefused(err), "%v", err)
	assert.Equal(t, tlsprobe.KindConnect, tlsprobe.KindOf(err))
	assert.Empty(t, d.all(), "the inner dialer was never called")
}

// --- Guarded HTTP client -------------------------------------------------------------------

func (e *fetchEnv) hops() {
	e.mux.HandleFunc("/hop/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("to"))
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	e.mux.HandleFunc("/end", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "end") })
}

// Redirect targets in every encoding the review brief lists: each is refused, and only vetted
// public addresses are ever dialed. Raw Location headers (not http.Redirect) so the client sees
// exactly these strings; 307 keeps the method (OCSP POST).
func TestReview2_RedirectEncodings(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.hops()
	for _, to := range []string{
		"//169.254.169.254/latest/meta-data/", "http://169.254.169.254:80/", "https://169.254.169.254:443/",
		"HTTP://169.254.169.254/", "http://169.254.169.254./", "http://0251.0376.0251.0376/", "http://2852039166/",
		"http://0xa9fea9fe/", "http://169.254.43518/", "http://[::ffff:a9fe:a9fe]/", "http://[::ffff:169.254.169.254]/",
		"http://[::a9fe:a9fe]/", "http://[64:ff9b::a9fe:a9fe]/", "http://[2002:a9fe:a9fe::]/",
		"http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", "http://[fe80::a9fe:a9fe%25eth0]/", "http://[fd00:ec2::254]/",
		"http://[::]/", "http://0.0.0.0/", "http://0/", "http://:80/", "http://metadata/", "http://Metadata.Google.Internal./",
		"http://x.internal/", "http://LOCALHOST/", "http://a.localhost/", "http://ca.example.com@169.254.169.254/",
		"http://169.254.169.254#@ca.example.com/", "http://loop.example.com/", "http://mapped.example.com/",
		"http://nat64.example.com/", "http://sixtofour.example.com/", "http://zone.example.com/", "http://mixed.example.com/",
		"http://ca.example.com:81/", "http://ca.example.com:080/", "http://ca.example.com:443@x/",
		"ftp://ca.example.com/", "gopher://ca.example.com:80/", "file:///etc/passwd", "data:,x",
	} {
		_, err := e.get(t, "http://ca.example.com/hop/?to="+url.QueryEscape(to))
		require.Error(t, err, to)
		assert.True(t, IsRefused(err), "%s: %v", to, err)
	}
	for _, d := range e.d.all() {
		require.Equal(t, "tcp 1.1.1.1:80", d, "only the vetted CA address is dialed")
	}
}

// IDN look-alikes: net/http maps the host with IDNA (UTS #46) before dialing, so fullwidth
// letters, circled digits and ideographic dots become ASCII. The guard sees the mapped name and
// refuses it; nothing is dialed or resolved.
func TestReview2_IDNLookalikes(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.hops()
	for _, raw := range []string{
		"http://ｌｏｃａｌｈｏｓｔ/", "http://ＬＯＣＡＬＨＯＳＴ/", "http://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ/", "http://１２７.０.０.１/",
		"http://①②⑦.⓪.⓪.①/", "http://127。0。0。1/", "http://169．254．169．254/", "http://ｍｅｔａｄａｔａ/",
		"http://metadata.google.ｉｎｔｅｒｎａｌ/", "http://bücher.localhost/",
	} {
		_, err := e.get(t, raw)
		require.Error(t, err, raw)
		assert.True(t, IsRefused(err), "%s: %v", raw, err)
		_, err = e.get(t, "http://ca.example.com/hop/?to="+url.QueryEscape(raw))
		require.Error(t, err, raw)
		assert.True(t, IsRefused(err), "redirect %s: %v", raw, err)
	}
	for _, d := range e.d.all() {
		require.Equal(t, "tcp 1.1.1.1:80", d)
	}
	for _, l := range e.res.lookups() {
		require.Equal(t, "ip ca.example.com.", l, "look-alikes never reach DNS")
	}
}

// DNS rebinding between hops: each hop is resolved again (no keep-alive), and a redirect back to
// the same host whose second answer is loopback is refused before any connection.
func TestReview2_RebindingBetweenHops(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.hops()
	e.res.seq = [][]string{{"1.1.1.1"}, {"127.0.0.1"}}
	_, err := e.get(t, "http://ca.example.com/hop/?to="+url.QueryEscape("http://ca.example.com/end"))
	var r *RefusedError
	require.ErrorAs(t, err, &r)
	assert.Equal(t, ReasonBlockedAddr, r.Reason)
	assert.Equal(t, []string{"tcp 1.1.1.1:80"}, e.d.all())
	assert.Len(t, e.res.lookups(), 2)
	// A new request to the same host is not served from a pooled connection either.
	_, err = e.get(t, "http://ca.example.com/end")
	require.ErrorAs(t, err, &r)
	assert.Len(t, e.d.all(), 1)
}

// A refused redirect frees the fetch slot (the client closes the redirect response).
func TestReview2_RefusedRedirectFreesSlot(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{MaxFetches: 1})
	e.hops()
	for range 3 {
		_, err := e.get(t, "http://ca.example.com/hop/?to="+url.QueryEscape("http://169.254.169.254/"))
		require.True(t, IsRefused(err), "%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ca.example.com/end", nil)
	require.NoError(t, err)
	resp, err := e.c.Do(req)
	require.NoError(t, err, "the slot was freed by every refused redirect")
	require.NoError(t, resp.Body.Close())
}

// Response headers are capped at 64 KiB.
func TestReview2_ResponseHeaderCap(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("a", 70<<10))
	})
	_, err := e.get(t, "http://ca.example.com/big")
	require.Error(t, err)
}

// --- Revocation through the guard, end to end ----------------------------------------------

// revPKI returns a leaf and its CA, the leaf carrying the given OCSP and CRL URLs.
func revPKI(t *testing.T, ocspURLs, crlURLs []string) [][]byte {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "review CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf.example.com"},
		DNSNames: []string{"leaf.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, ca, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	return [][]byte{leafDER, caDER}
}

// The guarded client's refusals reach certs through *url.Error and become the class "refused by
// the address policy"; the detail holds no address or host; the refusals are kept for the audit
// log with their detail; only the vetted CA address is dialed.
func TestReview2_RevocationThroughGuard(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.hops()
	rl := rules.MustLoad()
	ts, err := certs.NewTrustStore(rl, certs.TrustOptions{})
	require.NoError(t, err)
	rc, err := certs.NewRevocationChecker(certs.RevocationConfig{Client: e.c})
	require.NoError(t, err)
	der := revPKI(t, []string{"http://169.254.169.254/latest/meta-data/"},
		[]string{"http://ca.example.com/hop/?to=" + url.QueryEscape("http://[::ffff:10.0.0.5]/c.crl")})
	a, err := certs.Assess(context.Background(), &certs.Bundle{Name: "review", DER: der}, certs.Options{Rules: rl, Trust: ts, Revocation: rc})
	require.NoError(t, err)
	assert.Equal(t, "OCSP: refused by the address policy; CRL: refused by the address policy", a.Revocation.Detail)
	ref := rc.Refusals()
	require.Len(t, ref, 2)
	var r *RefusedError
	require.ErrorAs(t, ref[0], &r)
	assert.Contains(t, r.Detail, "169.254.169.254")
	require.ErrorAs(t, ref[1], &r)
	assert.Contains(t, r.Detail, "10.0.0.5")
	assert.Equal(t, []string{"tcp 1.1.1.1:80"}, e.d.all())
}

// --- Findings ------------------------------------------------------------------------------

// Finding M1: OCI's instance metadata service listens on fd00:c1::a9fe:a9fe on IPv6-only VNICs
// (docs.oracle.com .../Compute/Tasks/gettingmetadata.htm, checked 2026-12-05). It is in
// fc00::/7, so it is only "private" and reachable with QUANTUMSSL_ALLOW_PRIVATE; SPEC §10 says cloud
// metadata addresses are always blocked.
func TestReview2_M1_OCIMetadataIPv6IsAlwaysBlocked(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("fd00:c1::a9fe:a9fe")
	assert.Equal(t, ClassBlocked, Classify(a).Class)
	p, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "0.0.0.0/0,::/0", AllowPrivate: true})
	require.NoError(t, err)
	_, ok := p.CheckAddr(a)
	assert.False(t, ok)
}

// Finding M2: revocation fetches ignore QUANTUMSSL_ALLOWED_TARGETS, so with ALLOW_PRIVATE every
// private address on ports 80 and 443 is reachable through a certificate URL (from a scanned
// server or, if uploads run revocation, from an uploaded certificate), even when the allowlist
// names one small subnet.
func TestReview2_M2_RevocationPrivateOutsideAllowlist(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "10.20.0.0/16", AllowPrivate: true, CheckRevocation: true})
	require.NoError(t, err)
	d := &mapDialer{from: "10.99.0.1:80", to: "127.0.0.1:1"}
	res := &fakeResolver{answers: map[string][]string{"intranet-ca.example.com.": {"10.99.0.1"}}}
	c := New(p, Options{Resolver: res, Dialer: d}).HTTPClient()
	for _, raw := range []string{"http://10.99.0.1/", "http://intranet-ca.example.com/"} {
		resp, err := c.Get(raw)
		if resp != nil {
			_ = resp.Body.Close()
		}
		assert.True(t, IsRefused(err), "%s: %v", raw, err)
	}
	assert.Empty(t, d.all(), "a private address outside the allowlist was dialed")
}

// Finding L1: HTTPClient works whatever the policy says about revocation, so a wiring mistake
// in the server (step 5) would fetch certificate URLs in public mode, where D-093 forbids it.
func TestReview2_L1_HTTPClientFailsClosedWithoutRevocation(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Public, Options{})
	e.mux.HandleFunc("/crl", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "crl") })
	require.False(t, e.g.Policy().CheckRevocation())
	_, err := e.get(t, "http://ca.example.com/crl")
	assert.True(t, IsRefused(err), "%v", err)
	assert.Empty(t, e.d.all())
}

// Finding L2: internal mode treats IPv6 outside 2000::/3 as public, including the rest of
// 64:ff9b::/32 outside the /96 that is decoded (a translator configured with another length,
// or a future allocation, would reach the private IPv4 10.0.0.1 here).
func TestReview2_L2_InternalNonGlobalIPv6(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "::/0"})
	require.NoError(t, err)
	for _, a := range []string{"64:ff9b::1:a00:1", "64:ff9b:0:1::a9fe:a9fe"} {
		_, ok := p.CheckAddr(netip.MustParseAddr(a))
		assert.False(t, ok, a)
	}
}
