package ssrf

import (
	"net/netip"
	"strings"
)

// MaxNameLen is the longest host name accepted, without the trailing dot (RFC 1035 §2.3.4).
const MaxNameLen = 253

// Host is a parsed scan target host: either a normalised DNS name or an IP literal.
type Host struct {
	// Name is the DNS name in lowercase without a trailing dot; empty for an IP literal.
	Name string
	// Addr is the IP literal (IPv4-mapped IPv6 unmapped); invalid for a name.
	Addr netip.Addr
}

// IsIP reports whether the host is an IP literal.
func (h Host) IsIP() bool { return h.Addr.IsValid() }

// String is the name, or the canonical form of the IP literal.
func (h Host) String() string {
	if h.IsIP() {
		return h.Addr.String()
	}
	return h.Name
}

// ParseHost parses a host typed by a user (plan §11, G8). It accepts a DNS name (labels of
// letters, digits, '-' and '_', at most 63 characters each and 253 in all, one optional trailing
// dot) or an IP literal in canonical form: strict dotted-decimal IPv4, or IPv6 with or without
// brackets and without a zone. It never normalises anything else: every other IPv4 form
// (decimal, octal, hex, short, leading zeros) is refused, as is any name whose last label is a
// number, so the value cannot be read as an address by another parser (inet_aton, WHATWG URL).
// Errors are user messages and never contain an address.
func ParseHost(s string) (Host, error) {
	switch {
	case s == "":
		return Host{}, refuse(ReasonInvalidHost, "Enter a host name.", "empty host")
	case len(s) > MaxNameLen+2:
		return Host{}, refuse(ReasonInvalidHost, "The host name is too long.", "host longer than 255 characters")
	case strings.Contains(s, "://"):
		return Host{}, refuse(ReasonInvalidHost, "Enter only the host name, without a scheme such as https://.", "scheme in host")
	case strings.ContainsRune(s, '@'):
		return Host{}, refuse(ReasonInvalidHost, "Enter only the host name, without user information.", "user info in host")
	case strings.ContainsAny(s, "/?#\\"):
		return Host{}, refuse(ReasonInvalidHost, "Enter only the host name, without a path.", "path in host")
	case strings.ContainsRune(s, '%'):
		return Host{}, refuse(ReasonInvalidHost, "IPv6 zones and percent-encoding are not accepted.", "zone or percent-encoding in host")
	}
	for _, r := range s {
		if r > 0x7e {
			return Host{}, refuse(ReasonInvalidHost, "Enter internationalised names in their ASCII (xn--) form.", "non-ASCII host")
		}
		if r <= 0x20 {
			return Host{}, refuse(ReasonInvalidHost, "The host name contains spaces or control characters.", "space or control character in host")
		}
	}
	if inner, ok := strings.CutPrefix(s, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		a, err := netip.ParseAddr(inner)
		if !ok || err != nil || !a.Is6() {
			return Host{}, refuse(ReasonInvalidHost, "The bracketed IPv6 address is not valid.", "bad bracketed IPv6 literal")
		}
		return Host{Addr: a.Unmap()}, nil
	}
	if strings.ContainsRune(s, ':') {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is6() {
			return Host{}, refuse(ReasonInvalidHost, "Enter the port in the port field, not in the host name.", "colon in a host that is not an IPv6 literal")
		}
		return Host{Addr: a.Unmap()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return Host{Addr: a}, nil // strict dotted-decimal IPv4
	}
	name := strings.ToLower(strings.TrimSuffix(s, "."))
	if name == "" || len(name) > MaxNameLen {
		return Host{}, refuse(ReasonInvalidHost, "The host name is empty or longer than 253 characters.", "bad name length")
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !validLabel(l) {
			return Host{}, refuse(ReasonInvalidHost, "The host name is not valid: each label needs 1 to 63 letters, digits, '-' or '_', and cannot start or end with '-'.", "bad label")
		}
	}
	if endsInNumber(labels[len(labels)-1]) {
		return Host{}, refuse(ReasonInvalidHost, "Write IPv4 addresses in dotted-decimal form, such as 192.0.2.1.", "name ends in a number (non-canonical IPv4)")
	}
	return Host{Name: name}, nil
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// endsInNumber is the WHATWG URL "ends in a number" check: a last label that is all digits, or
// 0x followed by hex digits, makes some parsers read the whole name as an IPv4 address
// (inet_aton forms such as 127.1, 0x7f000001 or 2130706433).
func endsInNumber(l string) bool {
	if l == "" {
		return false
	}
	digits := strings.TrimLeft(l, "0123456789") == ""
	if digits {
		return true
	}
	if h, ok := strings.CutPrefix(l, "0x"); ok {
		return strings.TrimLeft(h, "0123456789abcdef") == ""
	}
	return false
}
