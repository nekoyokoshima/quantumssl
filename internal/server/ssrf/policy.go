package ssrf

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Mode is the portal's mode (SPEC §9.7, QUANTUMSSL_MODE).
type Mode string

const (
	// Internal is the default: authenticated users scan an allowlist of internal targets.
	Internal Mode = "internal"
	// Public is the anonymous, internet-facing mode: hostnames only, public addresses only.
	Public Mode = "public"
)

// Port lists (plan §11 G2, D-093).
var (
	// InternalPorts are the internal mode's default ports; QUANTUMSSL_ALLOWED_PORTS adds any port.
	InternalPorts = []int{443, 465, 636, 993, 995, 8443}
	// PublicPorts is the public default (SPEC §9.7).
	PublicPorts = []int{443}
	// PublicExtraPorts are the only ports QUANTUMSSL_ALLOWED_PORTS may add in public mode: TLS
	// service ports, so the portal cannot be used to probe other services of third parties.
	PublicExtraPorts = []int{443, 465, 636, 853, 993, 995, 8443}
)

// Minimum prefix lengths of a trusted proxy entry (D-093): a wider entry would let most of the
// internet forge X-Forwarded-For.
const (
	MinProxyBits4 = 12
	MinProxyBits6 = 28
)

// Config is the guard's part of the portal configuration, as read from the environment.
type Config struct {
	Mode            Mode
	AllowedTargets  string // QUANTUMSSL_ALLOWED_TARGETS: comma-separated CIDRs and domain suffixes
	AllowedPorts    string // QUANTUMSSL_ALLOWED_PORTS: comma-separated ports added to the defaults
	AllowPrivate    bool   // QUANTUMSSL_ALLOW_PRIVATE
	CheckRevocation bool   // QUANTUMSSL_CHECK_REVOCATION
	DenyCIDRs       string // QUANTUMSSL_DENY_CIDRS: always blocked, both modes (D-094)
}

// Policy is a validated Config.
type Policy struct {
	mode         Mode
	suffixes     []string
	cidrs        []netip.Prefix
	deny         []netip.Prefix
	ports        []int
	allowPrivate bool
	revocation   bool
	t            *tables
}

// NewPolicy validates c. Every error is a startup refusal with a message for the operator.
func NewPolicy(c Config) (*Policy, error) {
	p := &Policy{mode: c.Mode, allowPrivate: c.AllowPrivate, revocation: c.CheckRevocation, t: defaultTables}
	switch c.Mode {
	case Internal:
		p.ports = slices.Clone(InternalPorts)
	case Public:
		p.ports = slices.Clone(PublicPorts)
		if c.AllowPrivate {
			return nil, fmt.Errorf("QUANTUMSSL_ALLOW_PRIVATE=true is not allowed in public mode (SPEC §9.7)")
		}
		if c.CheckRevocation {
			return nil, fmt.Errorf("QUANTUMSSL_CHECK_REVOCATION=true is not allowed in public mode: certificate URLs would let anyone direct the portal's requests (D-093)")
		}
	default:
		return nil, fmt.Errorf("QUANTUMSSL_MODE %q: want internal or public", c.Mode)
	}
	var err error
	if p.suffixes, p.cidrs, err = ParseAllowlist(c.AllowedTargets, c.Mode); err != nil {
		return nil, err
	}
	if p.deny, err = ParseDenyCIDRs(c.DenyCIDRs); err != nil {
		return nil, err
	}
	extra, err := ParsePorts(c.AllowedPorts, c.Mode)
	if err != nil {
		return nil, err
	}
	for _, n := range extra {
		if !slices.Contains(p.ports, n) {
			p.ports = append(p.ports, n)
		}
	}
	slices.Sort(p.ports)
	return p, nil
}

// Mode is the policy's mode.
func (p *Policy) Mode() Mode { return p.mode }

// Ports are the allowed scan ports, sorted.
func (p *Policy) Ports() []int { return slices.Clone(p.ports) }

// Restricted reports whether public mode is limited to the allowlist (G17: the home page notice).
func (p *Policy) Restricted() bool { return p.mode == Public && len(p.suffixes) > 0 }

// Disabled reports whether internal-mode portal scans are off because the allowlist is empty.
func (p *Policy) Disabled() bool {
	return p.mode == Internal && len(p.suffixes) == 0 && len(p.cidrs) == 0
}

// CheckRevocation reports whether OCSP and CRL fetches are enabled (never in public mode).
func (p *Policy) CheckRevocation() bool { return p.revocation }

// ParseAllowlist parses QUANTUMSSL_ALLOWED_TARGETS (plan §11 G6, G17; D-093). Entries are domain
// suffixes with at least two labels, or (internal mode only) CIDRs. Empty entries, ".", single
// labels and IP addresses written as suffixes are refused, because each would match far more
// than the operator meant.
func ParseAllowlist(s string, m Mode) (suffixes []string, cidrs []netip.Prefix, err error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil, nil
	}
	for raw := range strings.SplitSeq(s, ",") {
		e := strings.TrimSpace(raw)
		bad := func(why string) error {
			return fmt.Errorf("QUANTUMSSL_ALLOWED_TARGETS entry %q: %s", e, why)
		}
		if e == "" {
			return nil, nil, bad("empty entry (check for doubled or trailing commas)")
		}
		if strings.Contains(e, "/") {
			if m == Public {
				return nil, nil, bad("CIDR entries are not allowed in public mode; list domain suffixes (G17)")
			}
			p, perr := netip.ParsePrefix(e)
			if perr != nil || p.Addr().Zone() != "" {
				return nil, nil, bad("not a valid CIDR")
			}
			if p != p.Masked() {
				return nil, nil, bad("write the network address, " + p.Masked().String())
			}
			cidrs = append(cidrs, p)
			continue
		}
		if e == "." || strings.HasPrefix(e, ".") || strings.HasPrefix(e, "*") {
			return nil, nil, bad("write the suffix without a leading dot or wildcard, such as example.com")
		}
		h, herr := ParseHost(e)
		if herr != nil || h.IsIP() {
			return nil, nil, bad("not a domain suffix; write single addresses as CIDRs, such as 192.0.2.1/32")
		}
		if !strings.Contains(h.Name, ".") {
			return nil, nil, bad("a single-label suffix would match a whole top-level domain")
		}
		if !slices.Contains(suffixes, h.Name) {
			suffixes = append(suffixes, h.Name)
		}
	}
	return suffixes, cidrs, nil
}

// ParsePorts parses QUANTUMSSL_ALLOWED_PORTS. In public mode only PublicExtraPorts are allowed.
func ParsePorts(s string, m Mode) ([]int, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []int
	for raw := range strings.SplitSeq(s, ",") {
		e := strings.TrimSpace(raw)
		n, err := strconv.Atoi(e)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != e {
			return nil, fmt.Errorf("QUANTUMSSL_ALLOWED_PORTS entry %q: want a port number from 1 to 65535", e)
		}
		if m == Public && !slices.Contains(PublicExtraPorts, n) {
			return nil, fmt.Errorf("QUANTUMSSL_ALLOWED_PORTS entry %d: public mode allows only the TLS service ports %v", n, PublicExtraPorts)
		}
		out = append(out, n)
	}
	return out, nil
}

// ParseDenyCIDRs parses QUANTUMSSL_DENY_CIDRS (D-094, review 2 M3): addresses or CIDRs that are
// always blocked in both modes, for public address space that routes internally where the portal
// runs (cluster Service and Pod ranges, the portal's own addresses, company ranges, a local NAT64
// prefix). Entries must be masked; a /0 (or all of IPv4 written as IPv4-mapped IPv6) is refused.
func ParseDenyCIDRs(s string) ([]netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for raw := range strings.SplitSeq(s, ",") {
		e := strings.TrimSpace(raw)
		bad := func(why string) error {
			return fmt.Errorf("QUANTUMSSL_DENY_CIDRS entry %q: %s", e, why)
		}
		var p netip.Prefix
		if a, err := netip.ParseAddr(e); err == nil && a.Zone() == "" {
			p = netip.PrefixFrom(a, a.BitLen())
		} else if p, err = netip.ParsePrefix(e); err != nil || p.Addr().Zone() != "" {
			return nil, bad("not an IP address or CIDR")
		}
		if p != p.Masked() {
			return nil, bad("write the network address, " + p.Masked().String())
		}
		if p.Bits() == 0 || (p.Addr().Is4In6() && p.Bits() <= 96) {
			return nil, bad("a deny list entry cannot cover a whole address family")
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseTrustedProxies parses QUANTUMSSL_TRUSTED_PROXIES (plan §3 G3; D-093): addresses or CIDRs of
// the reverse proxies whose X-Forwarded-For and user header are believed. A CIDR wider than
// IPv4 /12 or IPv6 /28 is refused (an IPv4-mapped IPv6 prefix counts as IPv4).
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for raw := range strings.SplitSeq(s, ",") {
		e := strings.TrimSpace(raw)
		bad := func(why string) error {
			return fmt.Errorf("QUANTUMSSL_TRUSTED_PROXIES entry %q: %s", e, why)
		}
		var p netip.Prefix
		if a, err := netip.ParseAddr(e); err == nil && a.Zone() == "" {
			p = netip.PrefixFrom(a, a.BitLen())
		} else if p, err = netip.ParsePrefix(e); err != nil || p.Addr().Zone() != "" {
			return nil, bad("not an IP address or CIDR")
		}
		if p != p.Masked() {
			return nil, bad("write the network address, " + p.Masked().String())
		}
		bits, v4 := p.Bits(), p.Addr().Is4()
		if p.Addr().Is4In6() {
			bits, v4 = bits-96, true
		}
		if (v4 && bits < MinProxyBits4) || (!v4 && bits < MinProxyBits6) {
			return nil, bad(fmt.Sprintf("too wide: at most IPv4 /%d or IPv6 /%d", MinProxyBits4, MinProxyBits6))
		}
		out = append(out, p)
	}
	return out, nil
}

// matchSuffix reports whether name is a suffix entry or a subdomain of one (label boundaries).
func (p *Policy) matchSuffix(name string) bool {
	for _, s := range p.suffixes {
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

func (p *Policy) inCIDR(a netip.Addr) bool {
	for _, c := range p.cidrs {
		if c.Contains(a) {
			return true
		}
	}
	return false
}

// CheckAddr applies the address rules of the mode to a: QUANTUMSSL_DENY_CIDRS first (D-094), then
// the tables (Classify), the private rule, and the global unicast range 2000::/3 for IPv6 in both
// modes (review 2 L2; the private IPv6 ranges are classified before it). It ignores the
// allowlist.
func (p *Policy) CheckAddr(a netip.Addr) (Verdict, bool) {
	if d, ok := p.denied(a); ok {
		return Verdict{Class: ClassBlocked, Range: d}, false
	}
	v := p.t.classify(a)
	switch v.Class {
	case ClassBlocked:
		return v, false
	case ClassPrivate:
		return v, p.mode == Internal && p.allowPrivate
	}
	if u := a.Unmap(); u.Is6() && !global6.Contains(u) {
		if _, embedded := Embedded(u); !embedded {
			return Verdict{Class: ClassBlocked, Range: "outside 2000::/3 global unicast (RFC 4291 §2.4)"}, false
		}
	}
	return v, true
}

// denied reports whether a, or the IPv4 address embedded in it, is in QUANTUMSSL_DENY_CIDRS.
func (p *Policy) denied(a netip.Addr) (string, bool) {
	u := a.WithZone("").Unmap()
	cands := []netip.Addr{u}
	if v4, ok := Embedded(u); ok {
		cands = append(cands, v4)
	}
	for _, c := range cands {
		for _, d := range p.deny {
			if d.Contains(c) {
				return d.String() + " (QUANTUMSSL_DENY_CIDRS)", true
			}
		}
	}
	return "", false
}
