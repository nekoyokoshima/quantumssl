// Package ssrf is the portal's SSRF guard (SPEC §10, docs/plans/phase-3a.md §11, D-093).
//
// Every outbound connection the portal makes is decided here:
//   - ParseHost accepts a DNS name or a canonical IP literal, nothing that another parser could
//     read differently;
//   - a Policy holds the mode's rules (internal: allowlist and private switch; public: hostnames
//     only, public addresses only, the allowlist as an extra restriction);
//   - Guard.Vet resolves the absolute name once, checks every answer, and returns one vetted
//     address;
//   - Guard.Dialer dials only that address; Guard.HTTPClient vets every hop of a revocation
//     fetch the same way.
//
// There is no switch that unblocks loopback or any other blocked range. Tests reach local
// servers by injecting a resolver and an inner dialer (Options), never by relaxing the tables.
package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// Reason classifies a refusal. The server maps it to the audit action and the HTTP status.
type Reason string

// Refusal reasons.
const (
	ReasonInvalidHost  Reason = "invalid_host"   // ParseHost refused the input
	ReasonIPLiteral    Reason = "ip_literal"     // public mode: IP literals are not scanned
	ReasonPort         Reason = "port"           // port not in the allowed list
	ReasonBlockedName  Reason = "blocked_name"   // blocked or special-use name
	ReasonDisabled     Reason = "disabled"       // internal mode with an empty allowlist
	ReasonNotAllowed   Reason = "not_allowed"    // allowlist does not match
	ReasonTargetCheck  Reason = "target_check"   // the TargetCheck hook refused (3b opt-out list)
	ReasonDNS          Reason = "dns"            // resolution failed
	ReasonNoAddress    Reason = "no_address"     // the name has no addresses
	ReasonBlockedAddr  Reason = "blocked_addr"   // an answer or literal is blocked
	ReasonPrivateAddr  Reason = "private_addr"   // an answer or literal is private and not allowed
	ReasonPinned       Reason = "pinned"         // the pinned dialer was asked for another address
	ReasonURL          Reason = "url"            // revocation URL or redirect not allowed
	ReasonTooManyHops  Reason = "redirects"      // more redirects than allowed
	ReasonResponseType Reason = "response_type"  // unexpected response content type
	ReasonBusy         Reason = "busy"           // concurrency limit wait cancelled
	ReasonSpecialName  Reason = "special_use"    // public mode: single-label or special-use name
	ReasonUnresolvable Reason = "not_resolvable" // public mode: G21's single DNS message
	ReasonRevocation   Reason = "revocation_off" // revocation fetches are not enabled by the policy
)

// NotResolvableMessage is public mode's one message for NXDOMAIN, empty answers and answers
// that are not public (G21): it must not reveal which of them happened.
const NotResolvableMessage = "The name does not resolve to a public address that can be scanned."

// RefusedError is a refusal by the guard. Error() is the user message and never contains an IP
// address (A2); Detail is for the audit log and may.
type RefusedError struct {
	Reason Reason
	msg    string
	Detail string
}

func (e *RefusedError) Error() string { return e.msg }

// RefusedByPolicy marks the error for packages that cannot import ssrf (certs maps it to a
// reason class).
func (e *RefusedError) RefusedByPolicy() bool { return true }

func refuse(r Reason, msg, detail string) *RefusedError {
	return &RefusedError{Reason: r, msg: msg, Detail: detail}
}

// Refused builds a refusal for a TargetCheck hook (the opt-out list): msg is shown to the user,
// detail goes to the audit log only.
func Refused(r Reason, msg, detail string) *RefusedError { return refuse(r, msg, detail) }

// Resolver resolves host names; *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer opens connections; *net.Dialer satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Options are the guard's dependencies. Zero values take the defaults.
type Options struct {
	// Resolver defaults to net.DefaultResolver.
	Resolver Resolver
	// Dialer opens the connection to an address the guard has already vetted; it defaults to
	// a net.Dialer. Tests inject one that connects to a local server instead.
	Dialer Dialer
	// TargetCheck is the 3b opt-out list; nil = none. The server runs it through CheckTarget
	// right after parsing, before the per-target window, the rate limits and Vet (plan §4).
	TargetCheck func(ctx context.Context, h Host, port int) error
	// ResolveTimeout bounds one resolution; default 10 s.
	ResolveTimeout time.Duration
	// MaxFetches bounds concurrent revocation fetches through HTTPClient (A5); default 4.
	MaxFetches int
}

// DefaultResolver and DefaultDialer are used when Options leave them nil. Tests replace them
// (internal/nettest) so that no test reaches the network unless it injects its own (D-101).
var (
	DefaultResolver Resolver = net.DefaultResolver
	DefaultDialer   Dialer   = &net.Dialer{}
)

// Guard vets targets and makes the connections to them.
type Guard struct {
	p       *Policy
	o       Options
	fetches chan struct{}
}

// New returns a guard for p.
func New(p *Policy, o Options) *Guard {
	if o.Resolver == nil {
		o.Resolver = DefaultResolver
	}
	if o.Dialer == nil {
		o.Dialer = DefaultDialer
	}
	if o.ResolveTimeout <= 0 {
		o.ResolveTimeout = 10 * time.Second
	}
	if o.MaxFetches <= 0 {
		o.MaxFetches = 4
	}
	return &Guard{p: p, o: o, fetches: make(chan struct{}, o.MaxFetches)}
}

// Policy is the guard's policy.
func (g *Guard) Policy() *Policy { return g.p }

// Vetted is a target that passed every rule, with the one address every connection must use.
type Vetted struct {
	Host Host
	// Addr is the vetted address and port: the first resolved address (all of them passed).
	Addr netip.AddrPort
	// Resolved are all the addresses the name resolved to (for the audit log; never shown).
	Resolved []netip.Addr
}

// ProbeTarget is the tlsprobe target for v: the vetted IP literal as Host, so the probe never
// resolves again, and the name the user typed as SNI unless sni overrides it (plan §4 step 7).
func (v *Vetted) ProbeTarget(sni, starttls string) tlsprobe.Target {
	if sni == "" && !v.Host.IsIP() {
		sni = v.Host.Name
	}
	return tlsprobe.Target{Host: v.Addr.Addr().String(), Port: int(v.Addr.Port()), SNI: sni, StartTLS: starttls}
}

// CheckTarget parses host and runs the TargetCheck hook (the 3b opt-out list). The server calls
// it first, before the per-target window, the rate limits and Vet (plan §4, D-096): an opted-out
// host never gets a stored result and never spends a rate-limit token.
func (g *Guard) CheckTarget(ctx context.Context, host string, port int) (Host, error) {
	h, err := ParseHost(host)
	if err != nil {
		return Host{}, err
	}
	if g.o.TargetCheck != nil {
		if err := g.o.TargetCheck(ctx, h, port); err != nil {
			return Host{}, err
		}
	}
	return h, nil
}

// Vet checks a scan target (plan §4 step 4, §11): parse, port, names, allowlist, one resolution
// of the absolute name, and every answer. The opt-out hook is not part of it (CheckTarget). Any answer that fails rejects
// the whole target. Refusals are *RefusedError.
func (g *Guard) Vet(ctx context.Context, host string, port int) (*Vetted, error) {
	h, err := ParseHost(host)
	if err != nil {
		return nil, err
	}
	public := g.p.mode == Public
	switch {
	case public && h.IsIP():
		return nil, refuse(ReasonIPLiteral, "Enter a host name, not an IP address.", "IP literal "+h.String())
	case !containsPort(g.p.ports, port):
		return nil, refuse(ReasonPort, fmt.Sprintf("Port %d is not allowed; allowed ports: %s.", port, portList(g.p.ports)), "port "+strconv.Itoa(port))
	case !h.IsIP() && g.p.t.blockedName(h.Name):
		return nil, refuse(ReasonBlockedName, "This host name cannot be scanned.", "blocked name "+h.Name)
	case public && (!strings.Contains(h.Name, ".") || g.p.t.specialUse(h.Name)):
		return nil, refuse(ReasonSpecialName, "Enter a public host name: single-label names and special-use domains cannot be scanned.", "single-label or special-use name "+h.Name)
	case g.p.Disabled():
		return nil, refuse(ReasonDisabled, "Portal scans are disabled until an administrator sets QUANTUMSSL_ALLOWED_TARGETS.", "empty allowlist")
	}
	bySuffix := !h.IsIP() && g.p.matchSuffix(h.Name)
	if public && g.p.Restricted() && !bySuffix {
		return nil, refuse(ReasonNotAllowed, "Scans are currently limited to selected domains.", "not in the allowlist: "+h.Name)
	}
	addrs := []netip.Addr{h.Addr}
	if !h.IsIP() {
		if addrs, err = g.resolve(ctx, h.Name); err != nil {
			return nil, err
		}
	}
	for _, a := range addrs {
		if err := g.checkAnswer(h, a, bySuffix); err != nil {
			return nil, err
		}
	}
	return &Vetted{Host: h, Addr: netip.AddrPortFrom(addrs[0].Unmap(), uint16(port)), Resolved: addrs}, nil // #nosec G115 -- port checked against the allowed list (1-65535)
}

// resolve looks up the absolute name (a trailing dot, so the resolver's search domains never
// apply; G20, D-093) in both modes. In public mode every failure gets G21's single message.
func (g *Guard) resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	rctx, cancel := context.WithTimeout(ctx, g.o.ResolveTimeout)
	defer cancel()
	addrs, err := g.o.Resolver.LookupNetIP(rctx, "ip", name+".")
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		return nil, g.dnsRefusal(ReasonDNS, "The host name could not be resolved.", "resolve "+name+": "+err.Error())
	case len(addrs) == 0:
		return nil, g.dnsRefusal(ReasonNoAddress, "The host name has no addresses.", "resolve "+name+": no addresses")
	}
	return addrs, nil
}

func (g *Guard) dnsRefusal(r Reason, msg, detail string) *RefusedError {
	if g.p.mode == Public {
		return refuse(ReasonUnresolvable, NotResolvableMessage, string(r)+": "+detail)
	}
	return refuse(r, msg, detail)
}

// checkAnswer applies the address rules and, in internal mode, the allowlist to one address.
func (g *Guard) checkAnswer(h Host, a netip.Addr, bySuffix bool) error {
	detail := func(v Verdict) string { return h.String() + " -> " + a.String() + ": " + v.Range }
	v, ok := g.p.CheckAddr(a)
	if !ok {
		switch {
		case g.p.mode == Public:
			return refuse(ReasonUnresolvable, NotResolvableMessage, detail(v))
		case v.Class == ClassPrivate:
			return refuse(ReasonPrivateAddr, "The target is a private address, and private addresses are not allowed (QUANTUMSSL_ALLOW_PRIVATE).", detail(v))
		}
		return refuse(ReasonBlockedAddr, "The target is an address that can never be scanned.", detail(v))
	}
	if g.p.mode == Internal && !bySuffix && !g.p.inCIDR(a.Unmap()) {
		return refuse(ReasonNotAllowed, "The target is not in the allowed targets (QUANTUMSSL_ALLOWED_TARGETS).", h.String()+" -> "+a.String()+": not in an allowed CIDR or suffix")
	}
	return nil
}

func containsPort(ports []int, p int) bool {
	for _, x := range ports {
		if x == p {
			return true
		}
	}
	return false
}

func portList(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ", ")
}

// Dialer returns the pinned dialer for v (plan §11 "Dialing"): it accepts only "tcp" to exactly
// v.Addr, re-checks the address rules at dial time, and refuses anything else.
func (g *Guard) Dialer(v *Vetted) tlsprobe.Dialer { return &pinned{g: g, addr: v.Addr} }

type pinned struct {
	g    *Guard
	addr netip.AddrPort
}

func (d *pinned) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if network != "tcp" || err != nil || ap.Addr().Unmap() != d.addr.Addr() || ap.Port() != d.addr.Port() {
		return nil, refuse(ReasonPinned, "The connection was refused by the address policy.", fmt.Sprintf("pinned to %s, asked for %s %s", d.addr, network, address))
	}
	if v, ok := d.g.p.CheckAddr(d.addr.Addr()); !ok {
		return nil, refuse(ReasonBlockedAddr, "The connection was refused by the address policy.", d.addr.String()+": "+v.Range)
	}
	return d.g.o.Dialer.DialContext(ctx, "tcp", d.addr.String())
}

// IsRefused reports whether err is (or wraps) a refusal by the guard.
func IsRefused(err error) bool {
	var r *RefusedError
	return errors.As(err, &r)
}
