package cli

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// cliMaxRedirects matches the portal's guarded client (plan §11 A5).
const cliMaxRedirects = 3

// revocation returns the CLI's revocation settings, or nil when --check-revocation is off. The
// CLI passes its own client explicitly; certs has no default (review H1, D-093). The URL counts,
// total time, sizes and content types are the A5 limits, enforced by certs. Unlike the portal's
// guarded client this one honours the environment's proxy settings: the CLI is the operator's
// tool on the operator's network, and only fetches URLs from certificates the operator chose.
// It never connects to link-local addresses (cloud metadata; review 2, D-094).
func (a *App) revocation(on bool) *certs.RevocationConfig {
	if !on {
		return nil
	}
	c := a.RevocationClient
	if c == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: refuseLinkLocal}).DialContext
		c = &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, via []*http.Request) error {
				if len(via) > cliMaxRedirects {
					return errors.New("too many redirects")
				}
				return nil
			},
		}
	}
	return &certs.RevocationConfig{Client: c}
}

// refuseLinkLocal runs before every connect, with the address actually dialed (after resolution,
// for every Happy Eyeballs attempt and redirect): it refuses 169.254.0.0/16 and fe80::/10, where
// cloud metadata services listen.
func refuseLinkLocal(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("revocation fetch: unexpected address %q", address)
	}
	if ap.Addr().Unmap().IsLinkLocalUnicast() {
		return errors.New("revocation fetch: link-local addresses are not contacted")
	}
	return nil
}
