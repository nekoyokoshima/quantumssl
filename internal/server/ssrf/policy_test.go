package ssrf

import (
	"net/netip"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewPolicy(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(Config{Mode: Internal})
	require.NoError(t, err)
	assert.Equal(t, Internal, p.Mode())
	assert.Equal(t, InternalPorts, p.Ports())
	assert.True(t, p.Disabled(), "internal mode with an empty allowlist")
	assert.False(t, p.Restricted())
	assert.False(t, p.CheckRevocation())

	p, err = NewPolicy(Config{Mode: Internal, AllowedTargets: "example.com", AllowedPorts: "25, 8443,4433", CheckRevocation: true})
	require.NoError(t, err)
	assert.Equal(t, []int{25, 443, 465, 636, 993, 995, 4433, 8443}, p.Ports())
	assert.False(t, p.Disabled())
	assert.True(t, p.CheckRevocation())

	p, err = NewPolicy(Config{Mode: Public})
	require.NoError(t, err)
	assert.Equal(t, []int{443}, p.Ports())
	assert.False(t, p.Disabled(), "public mode needs no allowlist")
	assert.False(t, p.Restricted())

	p, err = NewPolicy(Config{Mode: Public, AllowedTargets: "ours.example.com", AllowedPorts: "853,8443"})
	require.NoError(t, err)
	assert.True(t, p.Restricted(), "G17 notice")
	assert.Equal(t, []int{443, 853, 8443}, p.Ports())

	refusals := []struct {
		c    Config
		want string
	}{
		{Config{Mode: ""}, "QUANTUMSSL_MODE"},
		{Config{Mode: "Public"}, "QUANTUMSSL_MODE"},
		{Config{Mode: Public, AllowPrivate: true}, "ALLOW_PRIVATE"},
		{Config{Mode: Public, CheckRevocation: true}, "CHECK_REVOCATION"},
		{Config{Mode: Public, AllowedPorts: "22"}, "TLS service ports"},
		{Config{Mode: Public, AllowedPorts: "3306"}, "TLS service ports"},
		{Config{Mode: Public, AllowedTargets: "10.0.0.0/8"}, "CIDR entries are not allowed in public mode"},
		{Config{Mode: Internal, AllowedPorts: "0"}, "1 to 65535"},
		{Config{Mode: Internal, AllowedTargets: "com"}, "single-label"},
	}
	for _, r := range refusals {
		_, err := NewPolicy(r.c)
		assert.ErrorContains(t, err, r.want, "%+v", r.c)
	}
}

func TestParseAllowlist(t *testing.T) {
	t.Parallel()
	s, c, err := ParseAllowlist(" Example.com , a.b.example.org., 10.0.0.0/8, 2001:db8::/32 ,0.0.0.0/0,::/0,example.com", Internal)
	require.NoError(t, err)
	assert.Equal(t, []string{"example.com", "a.b.example.org"}, s)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, c)

	s, c, err = ParseAllowlist("", Public)
	require.NoError(t, err)
	assert.Nil(t, s)
	assert.Nil(t, c)

	bad := []struct {
		in   string
		mode Mode
		want string
	}{
		{"example.com,,example.org", Internal, "empty entry"},
		{"example.com,", Internal, "empty entry"},
		{",", Public, "empty entry"},
		{".", Internal, "leading dot"},
		{".example.com", Internal, "leading dot"},
		{"*.example.com", Internal, "wildcard"},
		{"com", Internal, "single-label"},
		{"localhost", Public, "single-label"},
		{"192.0.2.1", Internal, "CIDRs"},
		{"2001:db8::1", Internal, "CIDRs"},
		{"0x7f000001", Internal, "CIDRs"},
		{"http://example.com", Internal, "not a valid CIDR"},
		{"10.0.0.1/8", Internal, "network address"},
		{"10.0.0.0/33", Internal, "not a valid CIDR"},
		{"fe80::%eth0/64", Internal, "not a valid CIDR"},
		{"198.51.100.0/24", Public, "not allowed in public mode"},
		{"example.com/24", Internal, "not a valid CIDR"},
	}
	for _, b := range bad {
		_, _, err := ParseAllowlist(b.in, b.mode)
		assert.ErrorContains(t, err, b.want, "%q (%s)", b.in, b.mode)
	}
}

func TestParsePorts(t *testing.T) {
	t.Parallel()
	got, err := ParsePorts("25, 2525", Internal)
	require.NoError(t, err)
	assert.Equal(t, []int{25, 2525}, got)
	got, err = ParsePorts(" ", Public)
	require.NoError(t, err)
	assert.Nil(t, got)
	for _, p := range PublicExtraPorts {
		_, err := ParsePorts(strconv.Itoa(p), Public)
		assert.NoError(t, err, p)
	}
	for _, in := range []string{"x", "0", "65536", "-1", "+443", "0443", "443,", "4 43", "22"} {
		mode := Internal
		if in == "22" {
			mode = Public
		}
		_, err := ParsePorts(in, mode)
		assert.Error(t, err, in)
	}
}

func TestParseTrustedProxies(t *testing.T) {
	t.Parallel()
	got, err := ParseTrustedProxies("10.0.0.0/12, 192.0.2.10, 2001:db0::/28, 2001:db8::1, ::ffff:10.0.0.0/108")
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/12"), netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("2001:db0::/28"), netip.MustParsePrefix("2001:db8::1/128"),
		netip.MustParsePrefix("::ffff:10.0.0.0/108"),
	}, got)
	got, err = ParseTrustedProxies("")
	require.NoError(t, err)
	assert.Nil(t, got)

	for in, want := range map[string]string{
		"0.0.0.0/0":           "too wide",
		"::/0":                "too wide",
		"10.0.0.0/8":          "too wide",
		"2001::/27":           "too wide",
		"::ffff:0.0.0.0/96":   "too wide", // all of IPv4, written as IPv4-mapped IPv6
		"::ffff:10.0.0.0/104": "too wide",
		"10.0.0.1/12":         "network address",
		"proxy.example":       "not an IP address or CIDR",
		"10.0.0.0/12,":        "not an IP address or CIDR",
		"fe80::1%eth0":        "not an IP address or CIDR",
	} {
		_, err := ParseTrustedProxies(in)
		assert.ErrorContains(t, err, want, in)
	}
}

func TestCheckAddr(t *testing.T) {
	t.Parallel()
	mustPolicy := func(c Config) *Policy {
		p, err := NewPolicy(c)
		require.NoError(t, err)
		return p
	}
	internal := mustPolicy(Config{Mode: Internal, AllowedTargets: "0.0.0.0/0"})
	private := mustPolicy(Config{Mode: Internal, AllowedTargets: "0.0.0.0/0", AllowPrivate: true})
	public := mustPolicy(Config{Mode: Public})
	cases := []struct {
		addr                      string
		internal, private, public bool
	}{
		{"8.8.8.8", true, true, true},
		{"10.0.0.1", false, true, false},
		{"100.64.0.1", false, true, false},
		{"fc00::1", false, true, false},
		{"fec0::1", false, true, false},
		{"127.0.0.1", false, false, false},
		{"169.254.169.254", false, false, false},
		{"fd00:ec2::254", false, false, false},
		{"fd20:ce::254", false, false, false}, // GCP metadata: blocked even with ALLOW_PRIVATE (D-094)
		{"fd00:c1::a9fe:a9fe", false, false, false},
		{"fd00:ec2::253", false, false, false},
		{"64:ff9b::808:808", true, true, true},  // NAT64 of a public address
		{"64:ff9b::a00:1", false, false, false}, // NAT64 of a private address
		{"2002:808:808::1", true, true, true},
		{"4000::1", false, false, false},          // outside 2000::/3: refused in both modes (review 2 L2)
		{"64:ff9b::1:a00:1", false, false, false}, // 64:ff9b::/32 outside the decoded /96
		{"::ffff:8.8.8.8", true, true, true},      // unmapped
		{"2606:4700:4700::1111", true, true, true},
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.addr)
		_, ok := internal.CheckAddr(a)
		assert.Equal(t, c.internal, ok, "internal %s", c.addr)
		_, ok = private.CheckAddr(a)
		assert.Equal(t, c.private, ok, "internal+private %s", c.addr)
		v, ok := public.CheckAddr(a)
		assert.Equal(t, c.public, ok, "public %s: %s", c.addr, v.Range)
	}
}
