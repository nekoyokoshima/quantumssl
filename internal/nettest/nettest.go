// Package nettest keeps tests off the network (D-101, after the whole-server review's 8.8.8.8
// incident). Packages that dial call Guard from TestMain: the default resolvers fail every
// lookup, and the default dialers reach loopback only (the testenv at 127.0.0.1). A test that
// needs other answers injects its own resolver and dialer, as every test should. Only tests
// import this package; CI also runs the Linux check with --network none.
package nettest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// ErrBlocked is returned for any lookup and any non-loopback dial made through a default.
var ErrBlocked = errors.New("nettest: network access in a test (inject a resolver and dialer; D-101)")

// Resolver fails every lookup.
type Resolver struct{}

// LookupNetIP implements the tlsprobe and ssrf resolver interfaces.
func (Resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return nil, fmt.Errorf("lookup %s: %w", host, ErrBlocked)
}

// Dialer connects to loopback addresses only.
type Dialer struct{}

// DialContext implements the tlsprobe and ssrf dialer interfaces.
func (Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !Loopback(address) {
		return nil, fmt.Errorf("dial %s %s: %w", network, address, ErrBlocked)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

// Loopback reports whether address is host:port with a loopback IP literal or localhost.
func Loopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// Install replaces the defaults: tlsprobe's and ssrf's resolvers and dialers, and Go's own
// net.DefaultResolver (used by every package that resolves names through the net package).
func Install() {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, ErrBlocked
	}}
	tlsprobe.DefaultDialer, tlsprobe.DefaultResolver = Dialer{}, Resolver{}
	ssrf.DefaultDialer, ssrf.DefaultResolver = Dialer{}, Resolver{}
}

// Main is a TestMain: Install, then run the tests.
func Main(m *testing.M) {
	Install()
	os.Exit(m.Run())
}
