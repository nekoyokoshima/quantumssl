package ssrf

import (
	"encoding/csv"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "regenerate special_purpose.yaml from the IANA snapshots")

// ianaRetrieved is when the snapshots in testdata/iana were downloaded (D-093).
const ianaRetrieved = "2026-12-05; registries last updated 2025-10-09"

var footnote = regexp.MustCompile(`\s*\[\d+\]`)

// ianaRows reads one IANA special-purpose registry CSV: address blocks (footnotes removed, a
// cell with several blocks split), names and RFC references.
func ianaRows(t *testing.T, file string) []rangeRow {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "iana", file))
	require.NoError(t, err)
	defer f.Close()
	recs, err := csv.NewReader(f).ReadAll()
	require.NoError(t, err)
	require.Equal(t, "Address Block", recs[0][0])
	var out []rangeRow
	for _, r := range recs[1:] {
		for blk := range strings.SplitSeq(footnote.ReplaceAllString(r[0], ""), ",") {
			p := netip.MustParsePrefix(strings.TrimSpace(blk))
			name := strings.Trim(strings.TrimSpace(r[1]), `"`)
			out = append(out, rangeRow{Prefix: p.String(), Name: name, RFC: strings.TrimSpace(r[2])})
		}
	}
	return out
}

func renderSpecial(rows []rangeRow) string {
	var b strings.Builder
	b.WriteString("# GENERATED from the IANA IPv4 and IPv6 Special-Purpose Address Registries\n")
	b.WriteString("# (iana.org/assignments/iana-ipv4-special-registry, iana-ipv6-special-registry; snapshots in\n")
	b.WriteString("# testdata/iana, retrieved " + ianaRetrieved + ") by TestSpecialPurposeMatchesIANA.\n")
	b.WriteString("# Regenerate: go test ./internal/server/ssrf -run TestSpecialPurposeMatchesIANA -update\n")
	b.WriteString("# Every entry is blocked unless blocklists.yaml lists it as private (D-093).\n")
	b.WriteString("special_purpose:\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "  - {prefix: %q, name: %q, rfc: %q}\n", r.Prefix, r.Name, r.RFC)
	}
	return b.String()
}

// TestSpecialPurposeMatchesIANA keeps special_purpose.yaml identical to what the snapshots derive.
func TestSpecialPurposeMatchesIANA(t *testing.T) {
	rows := append(ianaRows(t, "iana-ipv4-special-registry-1.csv"), ianaRows(t, "iana-ipv6-special-registry-1.csv")...)
	want := renderSpecial(rows)
	if *update {
		require.NoError(t, os.WriteFile("special_purpose.yaml", []byte(want), 0o600))
	}
	got, err := os.ReadFile("special_purpose.yaml")
	require.NoError(t, err)
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Fatalf("special_purpose.yaml differs from the IANA snapshots (-want +got):\n%s", diff)
	}
}

func TestTablesLoad(t *testing.T) {
	t.Parallel()
	tb, err := loadTables(blocklistsYAML, specialPurposeYAML)
	require.NoError(t, err)
	assert.Greater(t, len(tb.special), 40)
	for _, bad := range []struct{ hand, special string }{
		{"always_blocked: [{prefix: 10.0.0.1/8, name: x, source: y}]", "special_purpose: [{prefix: 1.0.0.0/8, name: x, rfc: y}]"},
		{"always_blocked: [{prefix: nope, name: x, source: y}]", "special_purpose: []"},
		{"always_blocked: [{prefix: 10.0.0.0/8, name: x}]", "special_purpose: []"},
		{"always_blocked: []", "special_purpose: []"},
		{"[", "special_purpose: []"},
		{"always_blocked: []", "["},
	} {
		_, err := loadTables([]byte(bad.hand), []byte(bad.special))
		assert.Error(t, err, bad.hand)
	}
}

// TestClassify covers both edges of every range the plan and the review name, and the embedded
// IPv4 forms (review M1).
func TestClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		addr string
		want Class
	}{
		// public
		{"8.8.8.8", ClassPublic}, {"1.1.1.1", ClassPublic}, {"2606:4700:4700::1111", ClassPublic},
		{"223.255.255.255", ClassPublic}, {"11.0.0.0", ClassPublic}, {"9.255.255.255", ClassPublic},
		// IANA IPv4 special-purpose (both edges where meaningful)
		{"0.0.0.0", ClassBlocked}, {"0.255.255.255", ClassBlocked},
		{"127.0.0.0", ClassBlocked}, {"127.0.0.1", ClassBlocked}, {"127.255.255.255", ClassBlocked},
		{"169.254.0.0", ClassBlocked}, {"169.254.169.254", ClassBlocked}, {"169.254.255.255", ClassBlocked},
		{"192.0.0.0", ClassBlocked}, {"192.0.0.255", ClassBlocked}, {"192.0.0.9", ClassBlocked}, {"192.0.0.170", ClassBlocked},
		{"192.0.2.0", ClassBlocked}, {"192.0.2.255", ClassBlocked},
		{"198.51.100.0", ClassBlocked}, {"198.51.100.255", ClassBlocked},
		{"203.0.113.0", ClassBlocked}, {"203.0.113.255", ClassBlocked},
		{"192.31.196.1", ClassBlocked}, {"192.52.193.1", ClassBlocked}, {"192.88.99.1", ClassBlocked}, {"192.175.48.1", ClassBlocked},
		{"240.0.0.0", ClassBlocked}, {"255.255.255.254", ClassBlocked}, {"255.255.255.255", ClassBlocked},
		// multicast and metadata (hand table)
		{"224.0.0.0", ClassBlocked}, {"239.255.255.255", ClassBlocked},
		{"168.63.129.16", ClassBlocked}, {"168.63.129.15", ClassPublic}, {"168.63.129.17", ClassPublic},
		{"100.100.100.200", ClassBlocked}, {"100.100.100.199", ClassPrivate},
		// private
		{"10.0.0.0", ClassPrivate}, {"10.255.255.255", ClassPrivate},
		{"172.16.0.0", ClassPrivate}, {"172.31.255.255", ClassPrivate}, {"172.15.255.255", ClassPublic}, {"172.32.0.0", ClassPublic},
		{"192.168.0.0", ClassPrivate}, {"192.168.255.255", ClassPrivate},
		{"100.64.0.0", ClassPrivate}, {"100.127.255.255", ClassPrivate}, {"100.63.255.255", ClassPublic}, {"100.128.0.0", ClassPublic},
		{"198.18.0.0", ClassPrivate}, {"198.19.255.255", ClassPrivate}, {"198.17.255.255", ClassPublic}, {"198.20.0.0", ClassPublic},
		// IPv6
		{"::", ClassBlocked}, {"::1", ClassBlocked}, {"::2", ClassBlocked},
		{"fe80::", ClassBlocked}, {"fe80::1", ClassBlocked}, {"febf:ffff::1", ClassBlocked},
		{"fc00::", ClassPrivate}, {"fdff:ffff::1", ClassPrivate}, {"fd00:ec2::254", ClassBlocked}, {"fd00:ec2::253", ClassBlocked},
		{"fd00:ec2::123", ClassBlocked}, {"fd00:ec2::ffff:ffff:ffff:ffff", ClassBlocked}, {"fd00:ec2:0:1::", ClassPrivate}, {"fd00:ec1::254", ClassPrivate},
		{"fd00:c1::a9fe:a9fe", ClassBlocked}, {"fd00:c1::a9fe:a9ff", ClassPrivate},
		{"fd20:ce::254", ClassBlocked}, {"fd20:ce::253", ClassPrivate}, {"fd20:ce::255", ClassPrivate}, // GCP (D-094)
		{"fec0::1", ClassPrivate}, {"feff::1", ClassPrivate},
		{"ff02::1", ClassBlocked}, {"ff00::", ClassBlocked},
		{"2001:db8::1", ClassBlocked}, {"2001:db8:ffff::1", ClassBlocked},
		{"3fff::1", ClassBlocked}, {"3fff:fff::1", ClassBlocked}, {"5f00::1", ClassBlocked},
		{"100::1", ClassBlocked}, {"100::1:0:0:1", ClassBlocked},
		{"2001::1", ClassBlocked}, {"2001:0:4136:e378:8000:63bf:3fff:fdd2", ClassBlocked}, // Teredo
		{"2001:2::1", ClassPrivate}, {"2001:10::1", ClassBlocked}, {"2001:20::1", ClassBlocked}, {"2001:30::1", ClassBlocked},
		{"2001:1ff::1", ClassBlocked}, {"2001:200::1", ClassPublic}, // end of 2001::/23
		{"2620:4f:8000::1", ClassBlocked},
		// IPv4-mapped (unmapped first), IPv4-compatible and SIIT
		{"::ffff:127.0.0.1", ClassBlocked}, {"::ffff:7f00:1", ClassBlocked}, {"::ffff:8.8.8.8", ClassPublic}, {"::ffff:10.0.0.1", ClassPrivate},
		{"::127.0.0.1", ClassBlocked}, {"::8.8.8.8", ClassBlocked}, {"::7f00:1", ClassBlocked},
		{"::ffff:0:7f00:1", ClassBlocked}, {"::ffff:0:808:808", ClassBlocked},
		// NAT64 well-known prefix: embedded IPv4 decides; private is blocked (plan §11)
		{"64:ff9b::8.8.8.8", ClassPublic}, {"64:ff9b::127.0.0.1", ClassBlocked}, {"64:ff9b::169.254.169.254", ClassBlocked},
		{"64:ff9b::10.0.0.1", ClassBlocked},
		// local-use NAT64 /48: blocked outright (review M1a: low 32 bits say 8.8.8.8)
		{"64:ff9b:1:7f00:1:0:808:808", ClassBlocked}, {"64:ff9b:1::808:808", ClassBlocked},
		// 6to4: IPv4 in bits 16-47 (review M1a: low 32 bits say 8.8.8.8)
		{"2002:808:808::1", ClassPublic}, {"2002:7f00:1::808:808", ClassBlocked}, {"2002:a00:1::1", ClassBlocked},
		{"2002:a9fe:a9fe::", ClassBlocked},
		// zones are never valid destinations
		{"fe80::1%eth0", ClassBlocked}, {"2606:4700:4700::1111%eth0", ClassBlocked},
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.addr)
		v := Classify(a)
		assert.Equal(t, c.want, v.Class, "%s: %s", c.addr, v.Range)
		if c.want != ClassPublic {
			assert.NotEmpty(t, v.Range, c.addr)
		}
	}
	assert.Equal(t, ClassBlocked, Classify(netip.Addr{}).Class)
}

func TestEmbedded(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, want string }{
		{"64:ff9b::c000:221", "192.0.2.33"},          // RFC 6052 §2.4 example
		{"2002:c000:221::1", "192.0.2.33"},           // RFC 3056 §2
		{"2002:7f00:1::808:808", "127.0.0.1"},        // bits 16-47, not the low 32
		{"64:ff9b:1:7f00:1:0:808:808", ""},           // not decoded: blocked outright
		{"2001:0:4136:e378:8000:63bf:3fff:fdd2", ""}, // Teredo: blocked outright
		{"::ffff:1.2.3.4", ""},                       // mapped: unmapped by the caller
		{"1.2.3.4", ""},
	}
	for _, c := range cases {
		got, ok := Embedded(netip.MustParseAddr(c.in))
		if c.want == "" {
			assert.False(t, ok, c.in)
			continue
		}
		assert.True(t, ok, c.in)
		assert.Equal(t, c.want, got.String(), c.in)
	}
}

func TestClassString(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "public", ClassPublic.String())
	assert.Equal(t, "private", ClassPrivate.String())
	assert.Equal(t, "blocked", ClassBlocked.String())
}
