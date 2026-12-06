package ssrf

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDenyCIDRs(t *testing.T) {
	t.Parallel()
	got, err := ParseDenyCIDRs(" 34.118.224.0/20, 203.0.113.7, 2001:db8:1::/48 ,64:ff9b:1::/48, ::ffff:198.51.100.0/120")
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("34.118.224.0/20"), netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("::ffff:198.51.100.0/120"),
	}, got)
	got, err = ParseDenyCIDRs("")
	require.NoError(t, err)
	assert.Nil(t, got)
	for in, want := range map[string]string{
		"0.0.0.0/0":         "whole address family",
		"::/0":              "whole address family",
		"::ffff:0.0.0.0/96": "whole address family",
		"10.0.0.1/8":        "network address",
		"10.0.0.0/8,":       "not an IP address or CIDR",
		"corp.example":      "not an IP address or CIDR",
		"fe80::1%eth0":      "not an IP address or CIDR",
	} {
		_, err := ParseDenyCIDRs(in)
		assert.ErrorContains(t, err, want, in)
	}
	_, err = NewPolicy(Config{Mode: Public, DenyCIDRs: "0.0.0.0/0"})
	assert.ErrorContains(t, err, "QUANTUMSSL_DENY_CIDRS")
}

// Review 2 M3 (D-094): denied CIDRs are blocked in both modes, before the allowlist and
// ALLOW_PRIVATE, also when embedded in NAT64 or 6to4, and at every place an address is checked.
func TestDenyCIDRs(t *testing.T) {
	t.Parallel()
	deny := "34.118.224.0/20,2606:4700:4700::/48,10.20.0.0/16"
	public, err := NewPolicy(Config{Mode: Public, DenyCIDRs: deny})
	require.NoError(t, err)
	internal, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "0.0.0.0/0,::/0,example.com", AllowPrivate: true,
		CheckRevocation: true, DenyCIDRs: deny})
	require.NoError(t, err)
	for _, p := range []*Policy{public, internal} {
		for a, ok := range map[string]bool{
			"34.118.224.1": false, "34.118.239.255": false, "34.118.240.0": true, "34.118.223.255": true,
			"::ffff:34.118.224.1": false, "64:ff9b::2276:e001": false, "2002:2276:e001::1": false,
			"2606:4700:4700::1111": false, "2606:4700:4701::1": true,
		} {
			v, got := p.CheckAddr(netip.MustParseAddr(a))
			assert.Equal(t, ok, got, "%s %s: %s", p.Mode(), a, v.Range)
			if !ok {
				assert.Contains(t, v.Range, "QUANTUMSSL_DENY_CIDRS")
			}
		}
	}
	_, ok := internal.CheckAddr(netip.MustParseAddr("10.20.0.1"))
	assert.False(t, ok, "the deny list wins over ALLOW_PRIVATE and the allowlist")
	_, ok = internal.CheckAddr(netip.MustParseAddr("10.21.0.1"))
	assert.True(t, ok)

	res := testResolver()
	res.answers["k8s.example.com."] = []string{"34.118.224.1"}
	_, err = New(public, Options{Resolver: res, Dialer: failDialer{t}}).Vet(context.Background(), "k8s.example.com", 443)
	r := assertRefused(t, err, ReasonUnresolvable, "34.118.224.1")
	assert.Equal(t, NotResolvableMessage, r.Error(), "G21: same message")
	gi := New(internal, Options{Resolver: res, Dialer: failDialer{t}})
	_, err = gi.Vet(context.Background(), "k8s.example.com", 443)
	assertRefused(t, err, ReasonBlockedAddr, "34.118.224.1")
	_, err = gi.dialURLHost(context.Background(), "tcp", "k8s.example.com:80")
	assertRefused(t, err, ReasonBlockedAddr, "34.118.224.1")
	_, err = gi.Dialer(&Vetted{Addr: netip.MustParseAddrPort("34.118.224.1:443")}).DialContext(context.Background(), "tcp", "34.118.224.1:443")
	assertRefused(t, err, ReasonBlockedAddr, "34.118.224.1")
}
