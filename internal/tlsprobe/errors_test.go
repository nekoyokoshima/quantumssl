package tlsprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Review M3 (D-093): every Scan failure has a kind the portal maps to a fixed message, while
// Error() keeps the CLI's detailed text.
func TestScan_ErrorKinds(t *testing.T) {
	t.Parallel()
	rl := rules.MustLoad()
	ip := fakeResolver{ips: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}
	refused := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}, Err: syscall.ECONNREFUSED}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name string
		ctx  context.Context
		t    Target
		o    Options
		want ErrorKind
		text string // the CLI text keeps the details
	}{
		{"no rules", context.Background(), Target{Host: "sim.test", Port: 443}, Options{}, KindInvalid, "no rules"},
		{"port", context.Background(), Target{Host: "sim.test", Port: 0}, Options{Rules: rl}, KindInvalid, "port 0"},
		{"starttls protocol", context.Background(), Target{Host: "sim.test", Port: 25, StartTLS: "x"}, Options{Rules: rl}, KindInvalid, "STARTTLS"},
		{"nxdomain", context.Background(), Target{Host: "sim.test", Port: 443},
			Options{Rules: rl, Resolver: fakeResolver{err: &net.DNSError{Err: "no such host", Name: "sim.test", Server: "192.0.2.53:53", IsNotFound: true}}},
			KindResolve, "192.0.2.53"},
		{"no addresses", context.Background(), Target{Host: "sim.test", Port: 443}, Options{Rules: rl, Resolver: fakeResolver{}}, KindResolve, "no addresses"},
		{"refused", context.Background(), Target{Host: "sim.test", Port: 443},
			Options{Rules: rl, Resolver: ip, Dialer: errDialer{refused}}, KindConnect, "192.0.2.10"},
		{"cancelled", cancelled, Target{Host: "192.0.2.10", Port: 443}, Options{Rules: rl, Dialer: errDialer{refused}}, KindCanceled, "canceled"},
		{"cancelled during resolve", cancelled, Target{Host: "sim.test", Port: 443},
			Options{Rules: rl, Resolver: fakeResolver{err: context.Canceled}}, KindCanceled, "canceled"},
	}
	for _, c := range cases {
		_, err := Scan(c.ctx, c.t, c.o)
		require.Error(t, err, c.name)
		assert.Equal(t, c.want, KindOf(err), "%s: %v", c.name, err)
		assert.Contains(t, err.Error(), c.text, c.name)
	}
	assert.Equal(t, ErrorKind(""), KindOf(errors.New("plain")))
	assert.Equal(t, ErrorKind(""), KindOf(nil))
}

type errDialer struct{ err error }

func (d errDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, d.err
}

func TestScan_StartTLSErrorKind(t *testing.T) {
	t.Parallel()
	// The server never sends the SMTP greeting: the STARTTLS exchange times out.
	rl := rules.MustLoad()
	d := &pipeDialer{sv: modernServer(t), rl: rl}
	_, err := Scan(context.Background(), Target{Host: "192.0.2.10", Port: 25, StartTLS: "smtp"},
		Options{Rules: rl, Dialer: d, Rate: -1, Timeout: 300 * time.Millisecond})
	d.wg.Wait()
	require.Error(t, err)
	assert.Equal(t, KindStartTLS, KindOf(err), "%v", err)
}

func TestScan_ConnectionLimitKind(t *testing.T) {
	t.Parallel()
	_, _, err := simScan(t, modernServer(t), func(o *Options) { o.MaxConnections = 3 })
	require.ErrorIs(t, err, ErrTooManyConnections)
	assert.Equal(t, KindConnectionLimit, KindOf(err))
}

// flakyDialer lets the first ok dials through, then fails with a net.OpError that carries both
// the target's and a local address, as a real dial or read error would.
type flakyDialer struct {
	inner Dialer
	ok    int64
	n     atomic.Int64
}

func (d *flakyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.n.Add(1) > d.ok {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Source: &net.TCPAddr{IP: net.ParseIP("10.9.9.9"), Port: 50123},
			Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}, Err: syscall.ECONNRESET}
	}
	return d.inner.DialContext(ctx, network, addr)
}

// Review M3: whatever connection fails during a scan, either the scan fails with a kind, or the
// result holds no address in its notes (the result is stored and shown by the portal).
func TestScan_MidScanFailures(t *testing.T) {
	t.Parallel()
	for ok := int64(1); ok <= 60; ok += 3 {
		t.Run(fmt.Sprint(ok), func(t *testing.T) {
			t.Parallel()
			res, _, err := simScan(t, modernServer(t), func(o *Options) {
				o.Dialer = &flakyDialer{inner: o.Dialer, ok: ok}
			})
			if err != nil {
				assert.NotEmpty(t, KindOf(err), "%v", err)
				return
			}
			for _, n := range res.Notes {
				assert.NotContains(t, n, "192.0.2.10", n)
				assert.NotContains(t, n, "10.9.9.9", n)
			}
		})
	}
}

func TestReason(t *testing.T) {
	t.Parallel()
	op := &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.ParseIP("10.9.9.9"), Port: 50123},
		Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}, Err: syscall.ECONNRESET}
	got := reason(fmt.Errorf("handshake: %w", op))
	assert.Equal(t, "read: "+syscall.ECONNRESET.Error(), got)
	assert.False(t, strings.Contains(got, "192.0.2.10") || strings.Contains(got, "10.9.9.9"))
	assert.Equal(t, "server sent alert 40", reason(errors.New("server sent alert 40")))
	assert.Equal(t, "dial: network error", reason(&net.OpError{Op: "dial", Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10")}}))
}

// opConn accepts every write and fails every read with a net.OpError carrying both addresses.
type opConn struct{ net.Conn }

func (c opConn) Read([]byte) (int, error) {
	return 0, &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{IP: net.ParseIP("10.9.9.9"), Port: 50123},
		Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}, Err: syscall.ECONNRESET}
}
func (c opConn) Write(p []byte) (int, error) { return len(p), nil }

type opConnDialer struct{}

func (opConnDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	_ = b.Close()
	return opConn{a}, nil
}

// Review M3: a failed own handshake becomes a note (Result.Notes, stored by the portal); the note
// carries the network operation and cause, never the target's or our own address.
func TestOwnHandshake_FailureReasonHasNoAddress(t *testing.T) {
	t.Parallel()
	refused := &net.OpError{Op: "dial", Net: "tcp", Source: &net.TCPAddr{IP: net.ParseIP("10.9.9.9"), Port: 50123},
		Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 443}, Err: syscall.ECONNREFUSED}
	for _, d := range []Dialer{errDialer{refused}, opConnDialer{}} {
		o := Options{Rules: rules.MustLoad(), Dialer: d, Rate: -1, Timeout: time.Second}.withDefaults()
		s := &scanner{o: o, t: Target{Host: "192.0.2.10", Port: 443}, addr: "192.0.2.10:443", sem: make(chan struct{}, 1)}
		s.res = &Result{}
		hs, why, err := s.ownHandshake(context.Background(), 0x001D, []uint16{0x1302}, DefaultSignatureSchemes)
		require.NoError(t, err)
		require.Nil(t, hs)
		require.NotEmpty(t, why)
		assert.NotContains(t, why, "192.0.2.10")
		assert.NotContains(t, why, "10.9.9.9")
		assert.Contains(t, why, ": ")
	}
}

// cancelDialer ends the scan's context during the dial and returns an unrelated error, as a
// dialer that ignores its context would.
type cancelDialer struct{ cancel context.CancelFunc }

func (d cancelDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.cancel()
	return nil, errors.New("connection refused")
}

func TestScan_FailureAfterCancelIsCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := Scan(ctx, Target{Host: "192.0.2.10", Port: 443}, Options{Rules: rules.MustLoad(), Dialer: cancelDialer{cancel}})
	assert.Equal(t, KindCanceled, KindOf(err), "%v", err)
}
