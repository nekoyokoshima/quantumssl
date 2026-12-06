package tlsprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// SSRF review (2026-12-05). The portal's guard (plan §11) passes the vetted IP literal as
// Target.Host and a pinned dialer. These tests prove the probe properties the guard relies on:
// one resolution per scan, and every connection (reachability check, raw probes, the crypto/tls
// fallback, STARTTLS) dialed through Options.Dialer to that one address, over "tcp".

// rebindResolver answers with a public address first and loopback afterwards (DNS rebinding).
type rebindResolver struct{ calls atomic.Int64 }

func (r *rebindResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	if r.calls.Add(1) == 1 {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

// noResolver fails the test if the probe resolves anything.
type noResolver struct{ t *testing.T }

func (r noResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.t.Errorf("unexpected DNS lookup of %q", host)
	return nil, errors.New("no DNS in this test")
}

// recordingDialer records every dial and passes it to the simulated server.
type recordingDialer struct {
	inner Dialer
	mu    sync.Mutex
	dials []string // "network address"
}

func (d *recordingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, network+" "+addr)
	d.mu.Unlock()
	return d.inner.DialContext(ctx, network, addr)
}

func (d *recordingDialer) all() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

func TestScan_RebindingResolvesOnceDialsOneAddress(t *testing.T) {
	t.Parallel()
	res := &rebindResolver{}
	var rec *recordingDialer
	r, _, err := simScan(t, modernServer(t), func(o *Options) {
		o.Resolver = res
		rec = &recordingDialer{inner: o.Dialer}
		o.Dialer = rec
	})
	require.NoError(t, err)
	require.Equal(t, int64(1), res.calls.Load(), "the target is resolved exactly once")
	dials := rec.all()
	require.Greater(t, len(dials), 1)
	for _, d := range dials {
		require.Equal(t, "tcp 192.0.2.10:443", d, "every connection goes to the first answer")
	}
	require.Equal(t, "192.0.2.10:443", r.Address)
}

// tlsprobe takes the first answer without judging it: vetting every answer is the guard's job
// (plan §11 "any address that is blocked ... rejects the whole target").
func TestScan_MixedAnswersDialOnlyTheFirst(t *testing.T) {
	t.Parallel()
	var rec *recordingDialer
	_, _, err := simScan(t, modernServer(t), func(o *Options) {
		o.Resolver = fakeResolver{ips: []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("127.0.0.1")}}
		rec = &recordingDialer{inner: o.Dialer}
		o.Dialer = rec
	})
	require.NoError(t, err)
	for _, d := range rec.all() {
		require.Equal(t, "tcp 192.0.2.10:443", d)
	}
}

// literalScan scans a simulated server reached by an IP literal, with a resolver that must not
// be called (the portal passes the vetted address this way).
func literalScan(t *testing.T, host, sni string) (*Result, []string, error) {
	t.Helper()
	rl := rules.MustLoad()
	d := &pipeDialer{sv: modernServer(t), rl: rl}
	rec := &recordingDialer{inner: d}
	o := Options{Rules: rl, Dialer: rec, Resolver: noResolver{t}, Rate: -1, Timeout: 5 * time.Second,
		TicketWindow: 500 * time.Millisecond, Concurrency: 4}
	res, err := Scan(context.Background(), Target{Host: host, Port: 443, SNI: sni}, o)
	d.wg.Wait()
	return res, rec.all(), err
}

func TestScan_IPLiteralIsNeverResolved(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, host, want string }{
		{"ipv4", "192.0.2.10", "tcp 192.0.2.10:443"},
		{"ipv4-mapped ipv6 is unmapped", "::ffff:192.0.2.10", "tcp 192.0.2.10:443"},
		{"bracketed ipv6", "[2001:db8::10]", "tcp [2001:db8::10]:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, dials, err := literalScan(t, tc.host, "sim.test")
			require.NoError(t, err)
			require.NotEmpty(t, dials)
			for _, d := range dials {
				require.Equal(t, tc.want, d)
			}
		})
	}
}

// Review finding M5: with an IP literal as Host, the probe sends SNI only when Target.SNI is set.
// The portal must put the name the user typed into Target.SNI (plan §4 step 7).
func TestScan_IPLiteralSendsSNIOnlyWhenGiven(t *testing.T) {
	t.Parallel()
	res, _, err := literalScan(t, "192.0.2.10", "")
	require.NoError(t, err)
	require.Empty(t, res.SNI, "no SNI for an IP literal without Target.SNI")
	res, _, err = literalScan(t, "192.0.2.10", "sim.test")
	require.NoError(t, err)
	require.Equal(t, "sim.test", res.SNI)
}

// Review finding L2: the probe dials an IPv6 zone as given. It does not vet; the portal's
// parser must refuse zones (plan §11, G8).
func TestResolve_KeepsZones(t *testing.T) {
	t.Parallel()
	ip, err := resolve(context.Background(), noResolver{t}, "fe80::1%eth0")
	require.NoError(t, err)
	require.Equal(t, "eth0", ip.Zone())
}
