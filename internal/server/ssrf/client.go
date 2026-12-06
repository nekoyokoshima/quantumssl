package ssrf

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// Revocation fetch limits enforced by the guarded client (plan §11 A5). The URL counts, the total
// time and the response sizes and types are enforced by internal/certs, which sees the URLs.
const (
	FetchTimeout = 10 * time.Second // per fetch, redirects included
	MaxRedirects = 3
)

// HTTPClient returns the guarded client for revocation fetches (plan §11 G9, A5):
//   - http and https only, ports 80 and 443 only, no user info, on every hop;
//   - each hop's host is parsed, resolved once (absolute name) and every answer checked against
//     the address rules of the mode (not the target allowlist: revocation URLs belong to CAs);
//     the connection goes to the first answer;
//   - every redirect is re-vetted that way, at most MaxRedirects;
//   - no proxy from the environment, no cookies, no connection reuse, no compression;
//   - private addresses only inside an allowlist CIDR (review 2 M2: a suffix is not enough, and
//     the allowlist applies to private revocation hosts even though it does not to public ones);
//   - at most Options.MaxFetches fetches at once across the whole guard;
//   - nothing at all unless the policy enables revocation and scans are not disabled (review 2
//     L1): a wiring mistake cannot make the portal fetch in public mode.
//
// The server builds revocation settings only through RevocationConfig.
func (g *Guard) HTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy:                  nil, // never HTTP(S)_PROXY from the environment
		DialContext:            g.dialURLHost,
		DisableKeepAlives:      true, // every hop is a fresh, vetted connection
		DisableCompression:     true,
		ForceAttemptHTTP2:      false,
		TLSHandshakeTimeout:    FetchTimeout,
		ResponseHeaderTimeout:  FetchTimeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport:     &guardedTransport{g: g, next: tr},
		CheckRedirect: checkRedirect,
		Timeout:       FetchTimeout,
	}
}

// CheckURL is the rule for every revocation URL and redirect target: absolute http or https
// with a host, no user info, and port 80 or 443 (explicit or implied).
func CheckURL(u *url.URL) error {
	bad := func(why string) error {
		return refuse(ReasonURL, "The URL is not allowed: "+why+".", why+": "+u.Redacted())
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return bad("only http and https are fetched")
	case u.User != nil:
		return bad("user information is not allowed")
	case u.Hostname() == "":
		return bad("no host")
	}
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		return bad("only ports 80 and 443 are fetched")
	}
	return nil
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	err := CheckURL(req.URL)
	if len(via) > MaxRedirects {
		err = refuse(ReasonTooManyHops, "Too many redirects.", "more than "+strconv.Itoa(MaxRedirects)+" redirects")
	}
	if err != nil {
		reportRefusal(req.Context(), err)
	}
	return err
}

type guardedTransport struct {
	g    *Guard
	next http.RoundTripper
}

func (t *guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.roundTrip(req)
	if err != nil {
		reportRefusal(req.Context(), err)
	}
	return resp, err
}

func (t *guardedTransport) roundTrip(req *http.Request) (*http.Response, error) {
	if !t.g.revocationOn() {
		return nil, refuse(ReasonRevocation, "Revocation checks are not enabled.", "revocation fetch with revocation off: "+req.URL.Redacted())
	}
	if err := CheckURL(req.URL); err != nil {
		return nil, err
	}
	select {
	case t.g.fetches <- struct{}{}:
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	release := sync.OnceFunc(func() { <-t.g.fetches })
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		release()
		return nil, err
	}
	resp.Body = &releaseBody{ReadCloser: resp.Body, release: release}
	return resp, nil
}

// releaseBody frees the fetch slot when the response body is closed.
type releaseBody struct {
	io.ReadCloser
	release func()
}

func (b *releaseBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

// dialURLHost vets the host of one hop and dials its first address.
func (g *Guard) dialURLHost(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil || (portStr != "80" && portStr != "443") || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return nil, refuse(ReasonURL, "The URL is not allowed: only ports 80 and 443 are fetched.", "dial "+network+" "+address)
	}
	h, err := ParseHost(host)
	if err != nil {
		return nil, err
	}
	if !h.IsIP() && (g.p.t.blockedName(h.Name) || (g.p.mode == Public && (!strings.Contains(h.Name, ".") || g.p.t.specialUse(h.Name)))) {
		return nil, refuse(ReasonBlockedName, "This host name cannot be fetched.", "blocked name "+h.Name)
	}
	addrs := []netip.Addr{h.Addr}
	if !h.IsIP() {
		if addrs, err = g.resolve(ctx, h.Name); err != nil {
			return nil, err
		}
	}
	for _, a := range addrs {
		v, ok := g.p.CheckAddr(a)
		if !ok {
			if g.p.mode == Public {
				return nil, refuse(ReasonUnresolvable, NotResolvableMessage, h.String()+" -> "+a.String()+": "+v.Range)
			}
			return nil, refuse(ReasonBlockedAddr, "The URL's host is an address that is not allowed.", h.String()+" -> "+a.String()+": "+v.Range)
		}
		if v.Class == ClassPrivate && !g.p.inCIDR(a.Unmap()) {
			return nil, refuse(ReasonPrivateAddr, "The URL's host is a private address outside the allowed targets.", h.String()+" -> "+a.String()+": private, not in an allowed CIDR")
		}
	}
	port, _ := strconv.Atoi(portStr)
	return g.o.Dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(addrs[0].Unmap(), uint16(port)).String()) // #nosec G115 -- port is 80 or 443
}

// revocationOn reports whether the policy allows revocation fetches: QUANTUMSSL_CHECK_REVOCATION
// is set (never in public mode) and portal scans are not disabled.
func (g *Guard) revocationOn() bool { return g.p.revocation && !g.p.Disabled() }

// RevocationConfig is the only way the server builds revocation settings (review 2 L1, D-094):
// nil when revocation is off, else the guarded client. Uploaded certificates are never checked
// for revocation (review 2 M2): the server passes this only for scans.
func (g *Guard) RevocationConfig() *certs.RevocationConfig {
	if !g.revocationOn() {
		return nil
	}
	return &certs.RevocationConfig{Client: g.HTTPClient(), OneMessage: g.p.mode == Public}
}

type sinkKey struct{}

// WithRefusalSink returns a context whose revocation fetches report every policy refusal to f
// (the server's revocation.refused_ssrf audit entry, plan §11). f may be called from the fetch's
// goroutine.
func WithRefusalSink(ctx context.Context, f func(*RefusedError)) context.Context {
	return context.WithValue(ctx, sinkKey{}, f)
}

func reportRefusal(ctx context.Context, err error) {
	var r *RefusedError
	if f, ok := ctx.Value(sinkKey{}).(func(*RefusedError)); ok && errors.As(err, &r) {
		f(r)
	}
}
