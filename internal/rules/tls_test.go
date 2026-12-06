package rules_test

import (
	"encoding/csv"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

var update = flag.Bool("update", false, "rewrite tls_suites.yaml from the IANA CSV snapshot")

// suiteKex maps the IANA key exchange part (before _WITH_) to kind and authentication.
var suiteKex = map[string][2]string{
	"NULL": {"null", "null"}, "RSA": {"rsa", "rsa"}, "RSA_EXPORT": {"rsa_export", "rsa"},
	"DHE_RSA": {"dhe", "rsa"}, "DHE_DSS": {"dhe", "dss"},
	"DHE_RSA_EXPORT": {"dhe_export", "rsa"}, "DHE_DSS_EXPORT": {"dhe_export", "dss"},
	"DH_RSA": {"dh", "rsa"}, "DH_DSS": {"dh", "dss"},
	"DH_RSA_EXPORT": {"dh_export", "rsa"}, "DH_DSS_EXPORT": {"dh_export", "dss"},
	"DH_anon": {"dh_anon", "anon"}, "DH_anon_EXPORT": {"dh_anon_export", "anon"},
	"ECDHE_RSA": {"ecdhe", "rsa"}, "ECDHE_ECDSA": {"ecdhe", "ecdsa"},
	"ECDH_RSA": {"ecdh", "rsa"}, "ECDH_ECDSA": {"ecdh", "ecdsa"}, "ECDH_anon": {"ecdh_anon", "anon"},
	"PSK": {"psk", "psk"}, "DHE_PSK": {"dhe_psk", "psk"}, "PSK_DHE": {"dhe_psk", "psk"},
	"ECDHE_PSK": {"ecdhe_psk", "psk"}, "RSA_PSK": {"rsa_psk", "rsa"},
	"SRP_SHA": {"srp", "srp"}, "SRP_SHA_RSA": {"srp", "rsa"}, "SRP_SHA_DSS": {"srp", "dss"},
	"KRB5": {"krb5", "krb5"}, "KRB5_EXPORT": {"krb5_export", "krb5"},
	"ECCPWD": {"eccpwd", "eccpwd"}, "GOSTR341112_256": {"gost", "gost"},
}

// suiteCipher maps the start of the cipher part to a rules.yaml cipher ID (or an unscored ID).
// Order matters: longer prefixes first.
var suiteCipher = [][2]string{
	{"RC4_40", "EXPORT"}, {"RC2_CBC_40", "EXPORT"}, {"DES40_CBC", "EXPORT"}, {"DES_CBC_40", "EXPORT"},
	{"RC4_128", "RC4"}, {"3DES_EDE_CBC", "3DES-EDE"}, {"DES_CBC", "DES"}, {"IDEA_CBC", "IDEA"}, {"SEED_CBC", "SEED"},
	{"AES_128_GCM", "AES-128-GCM"}, {"AES_256_GCM", "AES-256-GCM"},
	{"AES_128_CCM", "AES-128-CCM"}, {"AES_256_CCM", "AES-256-CCM"},
	{"AES_128_CBC", "AES-128-CBC"}, {"AES_256_CBC", "AES-256-CBC"},
	{"CAMELLIA_128", "CAMELLIA-128"}, {"CAMELLIA_256", "CAMELLIA-256"},
	{"ARIA_128", "ARIA-128"}, {"ARIA_256", "ARIA-256"},
	{"CHACHA20_POLY1305", "CHACHA20-POLY1305"},
	{"SHA256_SHA256", "NULL"}, {"SHA384_SHA384", "NULL"}, {"NULL", "NULL"},
	{"KUZNYECHIK", "KUZNYECHIK"}, {"MAGMA", "MAGMA"}, {"28147", "GOST28147"},
	{"SM4_GCM", "SM4-GCM"}, {"SM4_CCM", "SM4-CCM"}, {"AEGIS_128L", "AEGIS-128L"}, {"AEGIS_256", "AEGIS-256"},
	{"ASCONAEAD128", "ASCON-AEAD128"}, {"BELT_CHE256", "BELT-CHE256"}, {"BASH_PRG_AE2561", "BASH-PRG"},
}

var offered = map[string]bool{
	"null": true, "rsa": true, "rsa_export": true, "dhe": true, "dhe_export": true, "dh": true,
	"dh_export": true, "dh_anon": true, "dh_anon_export": true, "ecdhe": true, "ecdh": true,
	"ecdh_anon": true, "gost": true, "tls13": true,
}

func deriveSuite(code uint16, name string) (rules.Suite, error) {
	s := rules.Suite{Code: code, Name: name}
	switch name {
	case "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", "TLS_FALLBACK_SCSV":
		s.Kex, s.Auth, s.Cipher, s.MAC = "scsv", "none", "NULL", "none"
		return s, nil
	}
	body := strings.TrimPrefix(name, "TLS_")
	kexPart, cipherPart, legacy := strings.Cut(body, "_WITH_")
	if legacy {
		k, ok := suiteKex[kexPart]
		if !ok {
			return s, fmt.Errorf("unknown key exchange %q", kexPart)
		}
		s.Kex, s.Auth = k[0], k[1]
	} else {
		s.Kex, s.Auth, s.TLS13, cipherPart = "tls13", "certificate", true, body
	}
	for _, c := range suiteCipher {
		if strings.HasPrefix(cipherPart, c[0]) {
			s.Cipher = c[1]
			rest := strings.TrimPrefix(strings.TrimPrefix(cipherPart, c[0]), "_")
			if c[1] == "NULL" && strings.HasPrefix(cipherPart, "SHA") {
				rest = cipherPart[:6]
			}
			s.MAC = macOf(rest)
			break
		}
	}
	if s.Cipher == "" {
		return s, fmt.Errorf("unknown cipher %q", cipherPart)
	}
	aead := strings.Contains(cipherPart, "GCM") || strings.Contains(cipherPart, "CCM") || strings.Contains(cipherPart, "POLY1305")
	s.TLS12Only = legacy && (aead || s.MAC == "SHA256" || s.MAC == "SHA384")
	s.Offer = offered[s.Kex]
	return s, nil
}

func macOf(rest string) string {
	for _, m := range []string{"SHA512", "SHA384", "SHA256", "SHA", "MD5", "SM3", "ASCONHASH256", "BELT_HASH", "BASH256", "OMAC", "IMIT", "MGM_L", "MGM_S", "NULL"} {
		if strings.HasSuffix(rest, m) {
			return m
		}
	}
	return "AEAD"
}

var codeRE = regexp.MustCompile(`^0x([0-9A-F]{2}),0x([0-9A-F]{2})$`)

func ianaSuites(t *testing.T) []rules.Suite {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "iana", "tls-parameters-4.csv"))
	require.NoError(t, err)
	defer f.Close()
	recs, err := csv.NewReader(f).ReadAll()
	require.NoError(t, err)
	var out []rules.Suite
	for _, rec := range recs[1:] {
		m := codeRE.FindStringSubmatch(rec[0])
		if m == nil || !strings.HasPrefix(rec[1], "TLS_") {
			continue // ranges, Reserved, Unassigned
		}
		hi, _ := strconv.ParseUint(m[1], 16, 8)
		lo, _ := strconv.ParseUint(m[2], 16, 8)
		s, err := deriveSuite(uint16(hi<<8|lo), rec[1])
		require.NoError(t, err, rec[1])
		out = append(out, s)
	}
	return out
}

func renderSuites(ss []rules.Suite) string {
	var b strings.Builder
	b.WriteString("# TLS cipher suites (identification only; classification of the parts is in rules.yaml).\n")
	b.WriteString("# GENERATED from the IANA TLS Cipher Suites registry snapshot in testdata/iana/tls-parameters-4.csv\n")
	b.WriteString("# (retrieved 2026-12-04) by TestSuitesMatchIANA. Regenerate: go test ./internal/rules -run TestSuitesMatchIANA -update\n")
	b.WriteString("# offer: false = needs credentials an anonymous client cannot have (PSK, SRP, Kerberos, ECCPWD) or signalling (D-074).\n")
	b.WriteString("suites:\n")
	for _, s := range ss {
		fmt.Fprintf(&b, "  - {code: 0x%04X, name: %s, kex: %q, auth: %q, cipher: %q, mac: %s, tls13: %t, tls12_only: %t, offer: %t}\n",
			s.Code, s.Name, s.Kex, s.Auth, s.Cipher, s.MAC, s.TLS13, s.TLS12Only, s.Offer)
	}
	return b.String()
}

// TestSuitesMatchIANA keeps tls_suites.yaml identical to what the IANA registry snapshot derives.
func TestSuitesMatchIANA(t *testing.T) {
	want := renderSuites(ianaSuites(t))
	if *update {
		require.NoError(t, os.WriteFile("tls_suites.yaml", []byte(want), 0o600))
	}
	got, err := os.ReadFile("tls_suites.yaml")
	require.NoError(t, err)
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Fatalf("tls_suites.yaml differs from the IANA snapshot (-want +got):\n%s", diff)
	}
}

// TestSuites_CiphersAreClassified: every bulk cipher is either in rules.yaml or explicitly unscored.
func TestSuites_CiphersAreClassified(t *testing.T) {
	t.Parallel()
	r := load(t)
	known := map[string]bool{}
	for _, c := range r.Ciphers {
		known[c.ID] = true
	}
	for _, s := range r.Suites() {
		require.True(t, known[s.Cipher] || slices.Contains(rules.UnscoredCiphers, s.Cipher), "%s: cipher %s", s.Name, s.Cipher)
	}
}

func TestSuiteByCode(t *testing.T) {
	t.Parallel()
	r := load(t)
	cases := []struct {
		code             uint16
		name, kex, ciph  string
		tls13, tls12, of bool
	}{
		{0x1302, "TLS_AES_256_GCM_SHA384", "tls13", "AES-256-GCM", true, false, true},
		{0x1305, "TLS_AES_128_CCM_8_SHA256", "tls13", "AES-128-CCM", true, false, true},
		{0xC0B4, "TLS_SHA256_SHA256", "tls13", "NULL", true, false, true},
		{0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ecdhe", "AES-256-GCM", false, true, true},
		{0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "dhe", "AES-256-GCM", false, true, true},
		{0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "rsa", "AES-256-CBC", false, false, true},
		{0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "rsa", "3DES-EDE", false, false, true},
		{0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "rsa_export", "EXPORT", false, false, true},
		{0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", "dh_anon", "RC4", false, false, true},
		{0x0000, "TLS_NULL_WITH_NULL_NULL", "null", "NULL", false, false, true},
		{0x00AE, "TLS_PSK_WITH_AES_128_CBC_SHA256", "psk", "AES-128-CBC", false, true, false},
		{0x00FF, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", "scsv", "NULL", false, false, false},
	}
	for _, tc := range cases {
		s, ok := r.SuiteByCode(tc.code)
		require.True(t, ok, tc.name)
		require.Equal(t, tc.name, s.Name)
		require.Equal(t, tc.kex, s.Kex, tc.name)
		require.Equal(t, tc.ciph, s.Cipher, tc.name)
		require.Equal(t, tc.tls13, s.TLS13, tc.name)
		require.Equal(t, tc.tls12, s.TLS12Only, tc.name)
		require.Equal(t, tc.of, s.Offer, tc.name)
	}
	_, ok := r.SuiteByCode(0xFAFA)
	require.False(t, ok)
}

// TestDHGroups checks the RFC 5114 and RFC 7919 values (DECISIONS D-008, D-063): p and q are
// prime, q divides p-1, g generates the order-q subgroup, and the bit lengths match the RFCs.
func TestDHGroups(t *testing.T) {
	t.Parallel()
	r := load(t)
	want := map[string][3]int{ // bits, q bits, IKE group
		"rfc5114-1024-160": {1024, 160, 22}, "rfc5114-2048-224": {2048, 224, 23}, "rfc5114-2048-256": {2048, 256, 24},
		"ffdhe2048": {2048, 2047, 0}, "ffdhe3072": {3072, 3071, 0}, "ffdhe4096": {4096, 4095, 0},
		"ffdhe6144": {6144, 6143, 0}, "ffdhe8192": {8192, 8191, 0},
	}
	groups := r.DHGroups()
	require.Len(t, groups, len(want))
	one := big.NewInt(1)
	for _, g := range groups {
		t.Run(g.Name, func(t *testing.T) {
			t.Parallel()
			w, ok := want[g.Name]
			require.True(t, ok)
			p, q, gen := g.Prime(), g.Order(), g.Generator()
			require.Equal(t, w[0], p.BitLen())
			require.Equal(t, w[1], q.BitLen())
			require.Equal(t, w[2], g.IKEGroup)
			require.True(t, p.ProbablyPrime(1), "p prime")
			require.True(t, q.ProbablyPrime(1), "q prime")
			pm1 := new(big.Int).Sub(p, one)
			require.Zero(t, new(big.Int).Mod(pm1, q).Sign(), "q divides p-1")
			require.Zero(t, new(big.Int).Exp(gen, q, p).Cmp(one), "g has order q")
			found, ok := r.DHGroupByPrime(p)
			require.True(t, ok)
			require.Equal(t, g.Name, found.Name)
		})
	}
	_, ok := r.DHGroupByPrime(big.NewInt(23))
	require.False(t, ok)
}

func TestParseTLSTables_RejectsInvalid(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"unknown field": "suites:\n  - {code: 1, name: TLS_X, kex: rsa, cipher: NULL, bogus: 1}\n",
		"duplicate":     "suites:\n  - {code: 1, name: TLS_X, kex: rsa, cipher: NULL}\n  - {code: 1, name: TLS_Y, kex: rsa, cipher: NULL}\n",
		"missing kex":   "suites:\n  - {code: 1, name: TLS_X, cipher: NULL}\n",
		"empty":         "suites: []\n",
	} {
		_, err := rules.ParseSuites([]byte(doc))
		require.Error(t, err, name)
	}
	for name, doc := range map[string]string{
		"not hex":   "dh_groups:\n  - {name: x, kind: group, bits: 8, source: [RFC7919], p: zz, g: '2', q: '1'}\n",
		"bits":      "dh_groups:\n  - {name: x, kind: group, bits: 9, source: [RFC7919], p: 'FB', g: '2', q: '7D'}\n",
		"kind":      "dh_groups:\n  - {name: x, kind: odd, bits: 8, source: [RFC7919], p: 'FB', g: '2', q: '7D'}\n",
		"no source": "dh_groups:\n  - {name: x, kind: group, bits: 8, p: 'FB', g: '2', q: '7D'}\n",
		"decode":    "dh_groups: [\n",
	} {
		_, err := rules.ParseDHGroups([]byte(doc))
		require.Error(t, err, name)
	}
	_, err := rules.ParseSuites([]byte("suites: [\n"))
	require.Error(t, err)
}
