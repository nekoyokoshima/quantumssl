package ssrf

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// loopbackResolver maps every name to a blocked address.
type loopbackResolver struct{}

func (loopbackResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.169.254")}, nil
}

// FuzzParseHost (plan §15): ParseHost never panics; what it accepts is normalised; and no input
// ever vets to a blocked address, in either mode, with a resolver that answers every name with
// blocked addresses and an allowlist that matches everything.
func FuzzParseHost(f *testing.F) {
	for _, s := range []string{
		"example.com", "EXAMPLE.COM.", "127.0.0.1", "2130706433", "0x7f000001", "0177.0.0.1", "127.1",
		"::1", "[::1]", "::ffff:127.0.0.1", "::ffff:7f00:1", "::127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::",
		"64:ff9b:1:7f00:1:0:808:808", "fe80::1%eth0", "user@host", "http://x", "a..b", "xn--bcher-kva.example",
		"localhost.", "a.localhost", "metadata.google.internal", "[fd00:ec2::254]", "169.254.169.254", "8.8.8.8",
	} {
		f.Add(s)
	}
	if _, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "0.0.0.0/0,::/0,com,example", AllowPrivate: true}); err == nil {
		f.Fatal("a single-label allowlist suffix must be refused")
	}
	internal, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "0.0.0.0/0,::/0", AllowPrivate: true})
	if err != nil {
		f.Fatal(err)
	}
	public, err := NewPolicy(Config{Mode: Public})
	if err != nil {
		f.Fatal(err)
	}
	guards := []*Guard{
		New(internal, Options{Resolver: loopbackResolver{}, Dialer: failDialer{}}),
		New(public, Options{Resolver: loopbackResolver{}, Dialer: failDialer{}}),
	}
	f.Fuzz(func(t *testing.T, s string) {
		h, err := ParseHost(s)
		if err != nil {
			if !IsRefused(err) {
				t.Fatalf("%q: error is not a refusal: %v", s, err)
			}
			return
		}
		if h.IsIP() {
			if h.Addr.Zone() != "" || h.Addr.Is4In6() || h.Name != "" {
				t.Fatalf("%q: literal not canonical: %+v", s, h)
			}
		} else {
			n := h.Name
			if n == "" || len(n) > MaxNameLen || n != strings.ToLower(n) || strings.HasSuffix(n, ".") || strings.Contains(n, "..") {
				t.Fatalf("%q: name not normalised: %q", s, n)
			}
			last := n[strings.LastIndexByte(n, '.')+1:]
			if endsInNumber(last) {
				t.Fatalf("%q: accepted a name that ends in a number", s)
			}
			if _, err := netip.ParseAddr(n); err == nil {
				t.Fatalf("%q: a name parses as an address", s)
			}
		}
		for _, g := range guards {
			v, err := g.Vet(context.Background(), s, 443)
			if err != nil {
				continue
			}
			if c := Classify(v.Addr.Addr()); c.Class == ClassBlocked {
				t.Fatalf("%q (%s): vetted to blocked %s", s, g.p.mode, v.Addr)
			}
			if !h.IsIP() {
				t.Fatalf("%q (%s): a name vetted although every answer is blocked", s, g.p.mode)
			}
		}
	})
}
