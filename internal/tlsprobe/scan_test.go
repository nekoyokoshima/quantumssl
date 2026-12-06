package tlsprobe

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

func protocolsOf(r *Result) []string {
	var out []string
	for _, p := range r.Protocols {
		if p.Supported {
			out = append(out, p.ID)
		}
	}
	return out
}

func groupNames(gs []Group) []string {
	var out []string
	for _, g := range gs {
		out = append(out, g.Name)
	}
	return out
}

func suiteNames(r *Result, proto string) []string {
	for _, ps := range r.Suites {
		if ps.Protocol == proto {
			var out []string
			for _, s := range ps.Suites {
				out = append(out, s.Name)
			}
			return out
		}
	}
	return nil
}

func modernServer(t *testing.T) *simServer {
	chain, cfg := testChain(t, false)
	return &simServer{
		legacy:       map[uint16][]uint16{VersionTLS12: {0xC030, 0xC02F}},
		tls13:        true,
		groups13:     []uint16{0x11ED, 0x001D},
		serverPref:   true,
		suites13:     []uint16{0x1302, 0x1301},
		curves:       []uint16{0x0017, 0x001D},
		chain:        chain,
		goServer:     cfg,
		reneg:        true,
		fallbackSCSV: true,
	}
}

// TestScan_Modern: TLS 1.2 + 1.3 with a hybrid group, server preference, the own TLS 1.3
// handshake against crypto/tls (chain and tickets), and the extras.
func TestScan_Modern(t *testing.T) {
	t.Parallel()
	res, _, err := simScan(t, modernServer(t), nil)
	require.NoError(t, err)
	require.Equal(t, []string{"tls1.2", "tls1.3"}, protocolsOf(res))
	require.Equal(t, []string{"SecP384r1MLKEM1024", "x25519"}, groupNames(res.Groups))
	require.Equal(t, &GroupPreference{Selected: "SecP384r1MLKEM1024", Order: "server"}, res.GroupPreference)
	require.Equal(t, []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"}, suiteNames(res, "tls1.3"))
	require.Equal(t, []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, suiteNames(res, "tls1.2"))
	require.Equal(t, []string{"secp256r1", "x25519"}, groupNames(res.Curves))
	require.Equal(t, Extras{SecureRenegotiation: "yes", FallbackSCSV: "yes", Compression: "no"}, res.Extras)
	require.Len(t, res.Chain, 2)
	require.Equal(t, "TLS 1.3 handshake (SecP384r1MLKEM1024, Chrome signature_algorithms)", res.ChainSource)
	require.Equal(t, algo.No, res.EarlyData, res.EarlyDataNote)
	require.Equal(t, "sim.test", res.SNI)
	require.Equal(t, "192.0.2.10:443", res.Address)
	require.Positive(t, res.Connections)
	require.True(t, res.Supported("tls1.3"))
	require.False(t, res.Supported("ssl3"))
	require.False(t, res.Supported("nonsense"))
}

func TestScan_ClientPreferenceAndCompression(t *testing.T) {
	t.Parallel()
	sv := modernServer(t)
	sv.serverPref, sv.compression, sv.fallbackSCSV, sv.reneg = false, true, false, false
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.Equal(t, "client", res.GroupPreference.Order)
	require.Equal(t, Extras{SecureRenegotiation: "no", FallbackSCSV: "no", Compression: "yes"}, res.Extras)
}

// TestScan_OwnHandshakeGroups runs the probe's own TLS 1.3 handshake with each group it can
// compute, against Go's crypto/tls server.
func TestScan_OwnHandshakeGroups(t *testing.T) {
	t.Parallel()
	for _, g := range []uint16{0x0202, 0x11ED, 0x11EC, 0x11EB, 0x001D, 0x0017, 0x0018, 0x0019} {
		t.Run(groupName(&scanner{o: Options{Rules: rules.MustLoad()}}, g), func(t *testing.T) {
			t.Parallel()
			chain, cfg := testChain(t, g == 0x0018)
			sv := &simServer{tls13: true, groups13: []uint16{g}, suites13: []uint16{0x1302, 0x1301, 0x1303}, chain: chain, goServer: cfg}
			res, _, err := simScan(t, sv, nil)
			require.NoError(t, err)
			require.Len(t, res.Chain, 2)
			require.Contains(t, res.ChainSource, "TLS 1.3 handshake (")
			require.Equal(t, algo.No, res.EarlyData)
		})
	}
}

func TestScan_LegacyDHEAndRSA(t *testing.T) {
	t.Parallel()
	chain, _ := testChain(t, false)
	var fixed rules.DHGroup
	for _, g := range rules.MustLoad().DHGroups() {
		if g.Name == "rfc5114-2048-256" {
			fixed = g
		}
	}
	sv := &simServer{
		legacy: map[uint16][]uint16{VersionTLS12: {0x009F, 0x0035}, VersionTLS10: {0x0035}},
		dhP:    fixed.Prime(),
		chain:  chain,
	}
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"tls1.0", "tls1.2"}, protocolsOf(res))
	require.Equal(t, []DHParams{{Bits: 2048, Name: "rfc5114-2048-256", Kind: "dhe_fixed_subgroup", IKEGroup: 24}}, res.DH)
	require.Equal(t, 2048, res.RSAKeyTransportBits)
	require.Equal(t, "tls1.2 Certificate message", res.ChainSource)
	require.Equal(t, algo.No, res.EarlyData)
	require.Equal(t, "no", res.Extras.FallbackSCSV)
	kex := res.KeyExchanges(rules.MustLoad())
	require.Contains(t, kex, algo.KeyExchange{Kind: algo.KexDHEFixedSubgroup, Bits: 2048})
	require.Contains(t, kex, algo.KeyExchange{Kind: algo.KexRSATransport, Bits: 2048})
}

func TestScan_UnknownAndNamedDH(t *testing.T) {
	t.Parallel()
	chain, _ := testChain(t, false)
	var ffdhe rules.DHGroup
	for _, g := range rules.MustLoad().DHGroups() {
		if g.Name == "ffdhe3072" {
			ffdhe = g
		}
	}
	for _, tc := range []struct {
		name string
		p    func() DHParams
		dh   *simServer
	}{
		{"named", func() DHParams { return DHParams{Bits: 3072, Name: "ffdhe3072", Kind: "group"} }, &simServer{dhP: ffdhe.Prime()}},
		{"server specific", func() DHParams { return DHParams{Bits: 1024, Kind: "dhe"} }, &simServer{dhP: ffdhe.Prime().Rsh(ffdhe.Prime(), 2048)}},
	} {
		tc.dh.legacy = map[uint16][]uint16{VersionTLS12: {0x009F}}
		tc.dh.chain = chain
		res, _, err := simScan(t, tc.dh, nil)
		require.NoError(t, err, tc.name)
		require.Equal(t, []DHParams{tc.p()}, res.DH, tc.name)
	}
}

func TestScan_SSLv2AndSSL3(t *testing.T) {
	t.Parallel()
	chain, _ := testChain(t, false)
	sv := &simServer{
		sslv2:  true,
		legacy: map[uint16][]uint16{VersionSSL3: {0x000A}, VersionTLS10: {0x000A}},
		chain:  chain,
	}
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"ssl2", "ssl3", "tls1.0"}, protocolsOf(res))
	require.Equal(t, []string{"RC4", "3DES-EDE"}, res.SSLv2Ciphers)
	require.Contains(t, res.Ciphers(), "3DES-EDE")
	require.Contains(t, res.Ciphers(), "RC4")
}

// TestScan_Intolerant: a server that drops hellos with many suites is still enumerated.
func TestScan_Intolerant(t *testing.T) {
	t.Parallel()
	chain, _ := testChain(t, false)
	sv := &simServer{
		legacy:    map[uint16][]uint16{VersionTLS12: {0xC030, 0x0035, 0x009D}},
		curves:    []uint16{0x0017},
		chain:     chain,
		maxSuites: intolerantChunk,
	}
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384"}, suiteNames(res, "tls1.2"))
}

// TestScan_MisbehavingHRR: a server that never answers an empty key_share is detected through
// the crypto/tls fallback (SPEC §8.1).
func TestScan_MisbehavingHRR(t *testing.T) {
	t.Parallel()
	sv := modernServer(t)
	sv.noHRR, sv.legacy = true, nil
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"tls1.3"}, protocolsOf(res))
	require.NotEmpty(t, res.Groups)
	for _, g := range res.Groups {
		require.Equal(t, "handshake", g.Via)
	}
	require.Equal(t, "unknown", res.GroupPreference.Order)
	require.Contains(t, res.Notes[0], "full handshake")
	require.Len(t, res.Chain, 2)
}

func TestScan_NoComputableGroup(t *testing.T) {
	t.Parallel()
	sv := &simServer{tls13: true, groups13: []uint16{0x001E}, suites13: []uint16{0x1302}} // x448 only
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.False(t, res.ChainCollected())
	require.Equal(t, algo.Unknown, res.EarlyData)

	chain, _ := testChain(t, false)
	sv.legacy, sv.curves, sv.chain = map[uint16][]uint16{VersionTLS12: {0xC030}}, []uint16{0x0018}, chain
	res, _, err = simScan(t, sv, nil)
	require.NoError(t, err)
	require.True(t, res.ChainCollected())
	require.Equal(t, "tls1.2 Certificate message (TLS 1.3 handshake failed)", res.ChainSource)
	require.Contains(t, res.Notes, "The TLS 1.3 certificate chain could not be collected; the TLS 1.2 chain was graded instead.")
}

func TestScan_WeakSuites(t *testing.T) {
	t.Parallel()
	chain, _ := testChain(t, true) // P-384 leaf, for static ECDH
	sv := &simServer{
		legacy: map[uint16][]uint16{VersionTLS12: {0x0018, 0x0003, 0x0002, 0xC005, 0x0037, 0xC019}},
		curves: []uint16{0x0013}, // secp192r1: an "other curve"
		chain:  chain,
		dhP:    rules.MustLoad().DHGroups()[0].Prime(),
	}
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	rl := rules.MustLoad()
	kex := res.KeyExchanges(rl)
	for _, k := range []algo.KeyExchange{
		{Kind: algo.KexAnonymous}, {Kind: algo.KexExport},
		{Kind: algo.KexGroup, Group: "secp384r1"}, {Kind: algo.KexECDHEOtherCurve},
		{Kind: algo.KexDHEFixedSubgroup, Bits: 1024},
	} {
		require.Contains(t, kex, k)
	}
	require.True(t, res.StaticDH)
	require.Equal(t, "secp384r1", res.StaticECDHCurve)
	ciphers := res.Ciphers()
	for _, c := range []string{"RC4", "EXPORT", "NULL", "AES-256-CBC"} {
		require.Contains(t, ciphers, c)
	}
	ep := res.Endpoint(rl, rating.CertEvidence{LeafSubject: "CN=sim"})
	require.Equal(t, []string{"tls1.2"}, ep.Protocols)
	require.Equal(t, "CN=sim", ep.Cert.LeafSubject)
	require.Equal(t, res.Ciphers(), ep.Ciphers)
}

func TestScan_ExplicitCurve(t *testing.T) {
	t.Parallel()
	chain, _ := testChain(t, false)
	sv := &simServer{legacy: map[uint16][]uint16{VersionTLS12: {0xC030}}, curves: []uint16{0x0017}, chain: chain, explicitCurve: true}
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"explicit curve parameters"}, groupNames(res.Curves))
	require.Equal(t, []algo.KeyExchange{{Kind: algo.KexECDHEOtherCurve}}, res.KeyExchanges(rules.MustLoad()))
}

func TestScan_StartTLS(t *testing.T) {
	t.Parallel()
	sv := modernServer(t)
	sv.starttls = "smtp"
	res, _, err := simScan(t, sv, nil)
	require.NoError(t, err)
	require.Equal(t, "smtp", res.StartTLS)
	require.Equal(t, []string{"tls1.2", "tls1.3"}, protocolsOf(res))
	require.Len(t, res.Chain, 2)
}

func TestScan_Errors(t *testing.T) {
	t.Parallel()
	rl := rules.MustLoad()
	ctx := context.Background()
	_, err := Scan(ctx, Target{Host: "x", Port: 443}, Options{})
	require.ErrorContains(t, err, "no rules")
	_, err = Scan(ctx, Target{Host: "x", Port: 0}, Options{Rules: rl})
	require.ErrorContains(t, err, "out of range")
	_, err = Scan(ctx, Target{Host: "x", Port: 25, StartTLS: "gopher"}, Options{Rules: rl})
	require.ErrorContains(t, err, "unsupported STARTTLS")
	_, err = Scan(ctx, Target{Host: "x.test", Port: 443}, Options{Rules: rl, Resolver: fakeResolver{err: errors.New("nxdomain")}})
	require.ErrorContains(t, err, "nxdomain")
	_, err = Scan(ctx, Target{Host: "x.test", Port: 443}, Options{Rules: rl, Resolver: fakeResolver{}})
	require.ErrorContains(t, err, "no addresses")

	// Connection refused at the reachability check.
	_, _, err = simScan(t, modernServer(t), func(o *Options) { o.Dialer = &pipeDialer{fail: true} })
	require.ErrorContains(t, err, "connect")

	// STARTTLS failure at the reachability check.
	sv := modernServer(t)
	sv.starttls = "imap"
	_, err = Scan(ctx, Target{Host: "sim.test", Port: 143, StartTLS: "smtp"}, Options{Rules: rl, Rate: -1,
		Dialer: &pipeDialer{sv: sv, rl: rl}, Resolver: fakeResolver{ips: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}})
	require.ErrorContains(t, err, "starttls smtp")
}

func TestScan_ConnectionLimit(t *testing.T) {
	t.Parallel()
	_, d, err := simScan(t, modernServer(t), func(o *Options) { o.MaxConnections = 5 })
	require.ErrorIs(t, err, ErrTooManyConnections)
	require.LessOrEqual(t, d.dials.Load(), int64(5))
}

func TestScan_Cancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rl := rules.MustLoad()
	_, err := Scan(ctx, Target{Host: "192.0.2.1", Port: 443}, Options{Rules: rl, Concurrency: 1, Dialer: &pipeDialer{sv: modernServer(t), rl: rl}})
	require.Error(t, err)
}

// TestScan_RateLimit checks the spacing without sleeping: Sleep is injected.
func TestScan_RateLimit(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var slept []time.Duration
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	_, d, err := simScan(t, &simServer{legacy: map[uint16][]uint16{VersionTLS12: {0x0035}}}, func(o *Options) {
		o.Rate = 4
		o.Concurrency = 1
		o.Now = func() time.Time { return now }
		o.Sleep = func(_ context.Context, dur time.Duration) error {
			mu.Lock()
			defer mu.Unlock()
			slept = append(slept, dur)
			return nil
		}
	})
	require.NoError(t, err)
	// With a frozen clock every attempt after the first waits one more interval (250 ms).
	require.Len(t, slept, int(d.dials.Load())-1)
	require.Equal(t, 250*time.Millisecond, slept[0])
	require.True(t, slices.IsSorted(slept))
}

func TestLimiter(t *testing.T) {
	t.Parallel()
	var nilLim *limiter
	require.NoError(t, nilLim.wait(context.Background()))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.Error(t, sleepCtx(ctx, time.Hour))
	require.NoError(t, sleepCtx(context.Background(), time.Nanosecond))
	now := time.Now()
	l := &limiter{interval: time.Second, now: func() time.Time { return now }, sleep: func(context.Context, time.Duration) error { return errors.New("stop") }}
	require.NoError(t, l.wait(context.Background()))
	require.ErrorContains(t, l.wait(context.Background()), "stop")
}

func TestResolveAndHelpers(t *testing.T) {
	t.Parallel()
	ip, err := resolve(context.Background(), fakeResolver{}, "[::ffff:192.0.2.1]")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1", ip.String())
	require.True(t, isIP("::1"))
	require.False(t, isIP("example.test"))
	require.Equal(t, [][]uint16{{1, 2}, {3}}, chunks([]uint16{1, 2, 3}, 2))
	require.Equal(t, []uint16{1, 3}, remove([]uint16{1, 2, 3}, 2))
	require.Equal(t, "", curveGroupName("P-224"))
	require.Equal(t, "secp521r1", curveGroupName("P-521"))
	require.Equal(t, "secp256r1", curveGroupName("P-256"))
	require.Equal(t, "", legacyCurveName(0x9999))
	require.Empty(t, suiteKexOf(rules.MustLoad(), 0xFAFA))
	s := &scanner{o: Options{Rules: rules.MustLoad()}}
	require.Equal(t, "unknown (0xFAFA)", s.suiteInfo(0xFAFA).Name)
	require.Equal(t, "0xfafa", groupName(s, 0xFAFA))
	require.Equal(t, "x", s.name("x"))
	require.Equal(t, "x-02", s.name("x"))
}
