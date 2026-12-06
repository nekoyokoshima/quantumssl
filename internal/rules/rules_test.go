package rules_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

const (
	cnsa2 = rules.CNSA2
	nist  = rules.NIST

	pass    = rules.Pass
	interim = rules.Interim
	pqcNP   = rules.PQCNonProfile
	weak    = rules.Weak
	unknown = rules.Unknown
	na      = rules.NotApplicable
)

func load(t *testing.T) *rules.Rules {
	t.Helper()
	r, err := rules.Load()
	require.NoError(t, err)
	return r
}

// check is one classification case: name follows "<table>/<profile>/<row>".
type check struct {
	name    string
	profile rules.Profile
	got     func(r *rules.Rules, p rules.Profile) rules.Classification
	want    rules.Status
}

func run(t *testing.T, cases []check) {
	t.Helper()
	r := load(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := tc.got(r, tc.profile)
			require.Equal(t, tc.want, c.Status, "note: %s", c.Note)
			if c.Status != unknown {
				assert.NotEmpty(t, c.Sources, "every classification cites a source")
			}
		})
	}
}

func group(name string) func(*rules.Rules, rules.Profile) rules.Classification {
	return func(r *rules.Rules, p rules.Profile) rules.Classification {
		return r.KeyExchange(algo.KeyExchange{Kind: algo.KexGroup, Group: name}, p)
	}
}

func kex(kind string, bits int) func(*rules.Rules, rules.Profile) rules.Classification {
	return func(r *rules.Rules, p rules.Profile) rules.Classification {
		return r.KeyExchange(algo.KeyExchange{Kind: kind, Bits: bits}, p)
	}
}

func cipher(id string) func(*rules.Rules, rules.Profile) rules.Classification {
	return func(r *rules.Rules, p rules.Profile) rules.Classification { return r.Cipher(id, p) }
}

func hash(id string) func(*rules.Rules, rules.Profile) rules.Classification {
	return func(r *rules.Rules, p rules.Profile) rules.Classification { return r.Hash(id, p) }
}

func proto(id string) func(*rules.Rules, rules.Profile) rules.Classification {
	return func(r *rules.Rules, p rules.Profile) rules.Classification { return r.Protocol(id, p) }
}

func key(k algo.Key) func(*rules.Rules, rules.Profile) rules.Classification {
	return keyIn(k, rules.ContextPKI)
}

func keyIn(k algo.Key, ctx rules.Context) func(*rules.Rules, rules.Profile) rules.Classification {
	return func(r *rules.Rules, p rules.Profile) rules.Classification { return r.Key(k, p, ctx) }
}

func sig(s algo.Signature) func(*rules.Rules, rules.Profile) rules.Classification {
	return func(r *rules.Rules, p rules.Profile) rules.Classification { return r.Signature(s, p, rules.ContextPKI) }
}

func rsa(bits int) algo.Key                    { return algo.Key{Family: algo.FamilyRSA, Bits: bits} }
func ec(curve string) algo.Key                 { return algo.Key{Family: algo.FamilyECDSA, Curve: curve} }
func pqk(f algo.Family, param string) algo.Key { return algo.Key{Family: f, Param: param} }

// TestAppendixTableI covers every row of advisory Appendix Table I (CNSA 2.0).
func TestAppendixTableI(t *testing.T) {
	t.Parallel()
	run(t, []check{
		{"T1/cnsa2/AES-256", cnsa2, cipher("AES-256-GCM"), pass},
		{"T1/nist/AES-256", nist, cipher("AES-256-GCM"), pass},
		{"T1/cnsa2/AES-128-not-256", cnsa2, cipher("AES-128-GCM"), weak},
		{"T1/cnsa2/ML-KEM-1024", cnsa2, group("MLKEM1024"), pass},
		{"T1/nist/ML-KEM-1024", nist, group("MLKEM1024"), pass},
		{"T1/cnsa2/ML-KEM-768-not-1024", cnsa2, group("MLKEM768"), pqcNP},
		{"T1/cnsa2/ML-DSA-87", cnsa2, key(pqk(algo.FamilyMLDSA, "ML-DSA-87")), pass},
		{"T1/nist/ML-DSA-87", nist, key(pqk(algo.FamilyMLDSA, "ML-DSA-87")), pass},
		{"T1/cnsa2/ML-DSA-65-not-87", cnsa2, key(pqk(algo.FamilyMLDSA, "ML-DSA-65")), pqcNP},
		{"T1/cnsa2/SHA-384", cnsa2, hash("SHA-384"), pass},
		{"T1/cnsa2/SHA-512", cnsa2, hash("SHA-512"), pass},
		{"T1/nist/SHA-512", nist, hash("SHA-512"), pass},
		{"T1/cnsa2/LMS-code-signing", cnsa2, keyIn(pqk(algo.FamilyLMSHSS, "LMS"), rules.ContextCodeSigning), pass},
		{"T1/cnsa2/XMSS-code-signing", cnsa2, keyIn(algo.Key{Family: algo.FamilyXMSS}, rules.ContextCodeSigning), pass},
		{"T1/cnsa2/LMS-in-pki-not-allowed", cnsa2, key(pqk(algo.FamilyLMSHSS, "LMS")), pqcNP},
		{"T1/cnsa2/XMSS-in-pki-not-allowed", cnsa2, key(algo.Key{Family: algo.FamilyXMSS}), pqcNP},
		{"T1/cnsa2/SHA3-384-not-general-purpose", cnsa2, hash("SHA3-384"), weak},
		{"T1/cnsa2/SHA3-512-not-general-purpose", cnsa2, hash("SHA3-512"), weak},
	})
}

// TestAppendixTableII covers every row of advisory Appendix Table II (CNSA 1.0 = INTERIM).
func TestAppendixTableII(t *testing.T) {
	t.Parallel()
	run(t, []check{
		{"T2/cnsa2/AES-256", cnsa2, cipher("AES-256-GCM"), pass},
		{"T2/cnsa2/ECDH-P-384", cnsa2, group("secp384r1"), interim},
		{"T2/nist/ECDH-P-384", nist, group("secp384r1"), interim},
		{"T2/cnsa2/ECDSA-P-384", cnsa2, key(ec("P-384")), interim},
		{"T2/nist/ECDSA-P-384", nist, key(ec("P-384")), interim},
		{"T2/cnsa2/SHA-384", cnsa2, hash("SHA-384"), pass},
		{"T2/cnsa2/DH-3072-ffdhe3072", cnsa2, group("ffdhe3072"), interim},
		{"T2/cnsa2/DH-4096-ffdhe4096", cnsa2, group("ffdhe4096"), interim},
		{"T2/cnsa2/DHE-3072-tls12", cnsa2, kex(algo.KexDHE, 3072), interim},
		{"T2/cnsa2/DHE-2048-below-minimum", cnsa2, kex(algo.KexDHE, 2048), weak},
		{"T2/cnsa2/RSA-key-transport-3072", cnsa2, kex(algo.KexRSATransport, 3072), interim},
		{"T2/cnsa2/RSA-key-transport-2048-below-minimum", cnsa2, kex(algo.KexRSATransport, 2048), weak},
		{"T2/nist/RSA-key-transport-2048", nist, kex(algo.KexRSATransport, 2048), interim},
		{"T2/cnsa2/RSA-signature-3072", cnsa2, key(rsa(3072)), interim},
		{"T2/cnsa2/RSA-signature-4096", cnsa2, key(rsa(4096)), interim},
		{"T2/cnsa2/RSA-signature-2048-below-minimum", cnsa2, key(rsa(2048)), weak},
		{"T2/cnsa2/RSA-signature-3071-below-minimum", cnsa2, key(rsa(3071)), weak},
	})
}

// TestAdvisorySection1 covers every algorithm named in advisory §1.
func TestAdvisorySection1(t *testing.T) {
	t.Parallel()
	run(t, []check{
		{"§1/cnsa2/DSA", cnsa2, key(algo.Key{Family: algo.FamilyDSA, Bits: 3072}), weak},
		{"§1/nist/DSA", nist, key(algo.Key{Family: algo.FamilyDSA, Bits: 3072}), weak},
		{"§1/cnsa2/ECDH-x25519", cnsa2, group("x25519"), weak},
		{"§1/cnsa2/ECDH-x448", cnsa2, group("x448"), weak},
		{"§1/cnsa2/ECDH-P-256", cnsa2, group("secp256r1"), weak},
		{"§1/cnsa2/ECDH-P-521-allowed", cnsa2, group("secp521r1"), interim},
		{"§1/cnsa2/ECDH-brainpool", cnsa2, group("brainpoolP256r1tls13"), weak},
		{"§1/cnsa2/ECDHE-other-curve", cnsa2, kex(algo.KexECDHEOtherCurve, 0), weak},
		{"§1/cnsa2/ECDSA-P-256", cnsa2, key(ec("P-256")), weak},
		{"§1/cnsa2/ECDSA-P-521-allowed", cnsa2, key(ec("P-521")), interim},
		{"§1/cnsa2/ECDSA-brainpool", cnsa2, key(ec("brainpoolP256r1")), weak},
		{"§1/cnsa2/EdDSA-Ed25519", cnsa2, key(algo.Key{Family: algo.FamilyEd25519}), weak},
		{"§1/cnsa2/EdDSA-Ed448", cnsa2, key(algo.Key{Family: algo.FamilyEd448}), weak},
		{"§1/cnsa2/deprecated-DH-ffdhe2048", cnsa2, group("ffdhe2048"), weak},
		{"§1/cnsa2/deprecated-DH-1024", cnsa2, kex(algo.KexDHE, 1024), weak},
		{"§1/cnsa2/deprecated-DH-fixed-subgroup", cnsa2, kex(algo.KexDHEFixedSubgroup, 2048), weak},
		{"§2/cnsa2/IKE-group-22", cnsa2, func(r *rules.Rules, p rules.Profile) rules.Classification { return r.IKEGroup(22, p) }, weak},
		{"§2/cnsa2/IKE-group-23", cnsa2, func(r *rules.Rules, p rules.Profile) rules.Classification { return r.IKEGroup(23, p) }, weak},
		{"§2/nist/IKE-group-24", nist, func(r *rules.Rules, p rules.Profile) rules.Classification { return r.IKEGroup(24, p) }, weak},
		// Pairing-based crypto has no TLS or X.509 identifier; any unrecognised algorithm is UNKNOWN, never PASS.
		{"§1/cnsa2/pairing-based-unrecognised", cnsa2, key(algo.Key{Family: "BLS12-381"}), unknown},
	})
}

// TestFAQRules covers the FAQ rules summarised in docs/references.md §3.
func TestFAQRules(t *testing.T) {
	t.Parallel()
	run(t, []check{
		{"FAQ-p11/cnsa2/X25519Kyber768Draft00-obsolete", cnsa2, group("X25519Kyber768Draft00"), weak},
		{"FAQ-p11/cnsa2/SecP256r1Kyber768Draft00-obsolete", cnsa2, group("SecP256r1Kyber768Draft00"), weak},
		{"FAQ-p11/cnsa2/HSS", cnsa2, key(pqk(algo.FamilyLMSHSS, "HSS")), pqcNP},
		{"FAQ-p11/cnsa2/XMSSMT", cnsa2, key(algo.Key{Family: algo.FamilyXMSSMT}), pqcNP},
		{"FAQ-p11/cnsa2/SLH-DSA", cnsa2, key(pqk(algo.FamilySLHDSA, "SLH-DSA-SHA2-128s")), pqcNP},
		{"FAQ-p15/cnsa2/HashML-DSA", cnsa2, key(pqk(algo.FamilyHashMLDSA, "HashML-DSA-87-with-SHA512")), pqcNP},
		{"FAQ-p15/cnsa2/FN-DSA-no-oid-unrecognised", cnsa2, key(algo.Key{Family: "FN-DSA"}), unknown},
		{"FAQ-p14/cnsa2/SHA3-general-purpose", cnsa2, hash("SHA3-384"), weak},
		{"FAQ-p24/cnsa2/small-curve-P-256", cnsa2, key(ec("P-256")), weak},
		{"FAQ-p24/cnsa2/RSA-3072", cnsa2, key(rsa(3072)), interim},
		{"FAQ-p27/cnsa2/Ascon-AEAD128-not-CNSA", cnsa2, cipher("ASCON-AEAD128"), weak},
		{"FAQ-p30/cnsa2/composite-ML-DSA", cnsa2, key(pqk(algo.FamilyComposite, "MLDSA87-ECDSA-P384-SHA512")), pqcNP},
		{"FAQ-p30/nist/composite-ML-DSA", nist, key(pqk(algo.FamilyComposite, "MLDSA87-ECDSA-P384-SHA512")), pqcNP},
	})
	// The IKEv2 rule (P-384 plus additional ML-KEM-1024 = PASS) belongs to the config and pcap
	// analysers (Phase 5) and is tested there.
}

// TestNISTIR8547 covers the IR 8547 rules summarised in docs/references.md §4.
func TestNISTIR8547(t *testing.T) {
	t.Parallel()
	run(t, []check{
		{"IR8547-T5/nist/X25519MLKEM768", nist, group("X25519MLKEM768"), pass},
		{"IR8547-T5/nist/SecP256r1MLKEM768", nist, group("SecP256r1MLKEM768"), pass},
		{"IR8547-T5/nist/MLKEM512", nist, group("MLKEM512"), pass},
		{"IR8547-T5/nist/MLKEM768", nist, group("MLKEM768"), pass},
		{"IR8547-T3/nist/ML-DSA-44", nist, key(pqk(algo.FamilyMLDSA, "ML-DSA-44")), pass},
		{"IR8547-T3/nist/SLH-DSA", nist, key(pqk(algo.FamilySLHDSA, "SLH-DSA-SHAKE-256f")), pass},
		{"IR8547-T3/nist/HashML-DSA", nist, key(pqk(algo.FamilyHashMLDSA, "HashML-DSA-44-with-SHA512")), pass},
		{"IR8547-T3/nist/HashSLH-DSA", nist, key(pqk(algo.FamilyHashSLHDSA, "HashSLH-DSA-SHA2-128s-with-SHA256")), pass},
		{"IR8547-T3/nist/LMS", nist, key(pqk(algo.FamilyLMSHSS, "LMS")), pass},
		{"IR8547-T3/nist/HSS", nist, key(pqk(algo.FamilyLMSHSS, "HSS")), pass},
		{"IR8547-T3/nist/XMSS", nist, key(algo.Key{Family: algo.FamilyXMSS}), pass},
		{"IR8547-T3/nist/XMSSMT", nist, key(algo.Key{Family: algo.FamilyXMSSMT}), pass},
		{"IR8547-T2/nist/RSA-2048", nist, key(rsa(2048)), interim},
		{"IR8547-T2/nist/RSA-below-112-bit", nist, key(rsa(1024)), weak},
		{"IR8547-T2/nist/ECDSA-P-256", nist, key(ec("P-256")), interim},
		{"IR8547-T2/nist/ECDSA-P-224", nist, key(ec("P-224")), interim},
		{"IR8547-T2/nist/ECDSA-P-192-below-112-bit", nist, key(ec("P-192")), weak},
		{"IR8547-T2/nist/EdDSA-Ed25519", nist, key(algo.Key{Family: algo.FamilyEd25519}), interim},
		{"IR8547-T4/nist/ECDH-x25519", nist, group("x25519"), interim},
		{"IR8547-T4/nist/ECDH-P-256", nist, group("secp256r1"), interim},
		{"IR8547-T4/nist/FFDH-2048", nist, group("ffdhe2048"), interim},
		{"IR8547-T4/nist/DHE-1024-below-112-bit", nist, kex(algo.KexDHE, 1024), weak},
		{"IR8547-T4/nist/RSA-key-transport-1024", nist, kex(algo.KexRSATransport, 1024), weak},
		{"IR8547-T6/nist/AES-128", nist, cipher("AES-128-GCM"), pass},
		{"IR8547-T6/nist/3DES-112-bit", nist, cipher("3DES-EDE"), weak},
		{"IR8547-T7/nist/Ascon-AEAD128", nist, cipher("ASCON-AEAD128"), pass},
		{"IR8547-T7/nist/ChaCha20-not-approved", nist, cipher("CHACHA20-POLY1305"), weak},
		{"IR8547-T8/nist/SHA-1", nist, hash("SHA-1"), weak},
		{"IR8547-T8/nist/SHA-224", nist, hash("SHA-224"), interim},
		{"IR8547-T8/nist/SHA-256", nist, hash("SHA-256"), pass},
	})
}

// TestProtocols covers every protocol row.
func TestProtocols(t *testing.T) {
	t.Parallel()
	cases := []check{}
	for _, row := range []struct {
		id         string
		cnsa, nist rules.Status
	}{
		{algo.SSL2, weak, weak}, {algo.SSL3, weak, weak}, {algo.TLS10, weak, weak},
		{algo.TLS11, weak, weak}, {algo.TLS12, interim, interim}, {algo.TLS13, pass, pass},
	} {
		cases = append(cases,
			check{"§2/cnsa2/" + row.id, cnsa2, proto(row.id), row.cnsa},
			check{"§2/nist/" + row.id, nist, proto(row.id), row.nist})
	}
	cases = append(cases, check{"§2/cnsa2/unrecognised", cnsa2, proto("dtls1.0"), unknown})
	run(t, cases)
}

// TestGroupCodePoints pins every code point verified in IANA (DECISIONS D-001).
func TestGroupCodePoints(t *testing.T) {
	t.Parallel()
	r := load(t)
	cases := []struct {
		name string
		code uint16
		pqc  bool
	}{
		{"MLKEM512", 0x0200, true}, {"MLKEM768", 0x0201, true}, {"MLKEM1024", 0x0202, true},
		{"SecP256r1MLKEM768", 0x11EB, true}, {"X25519MLKEM768", 0x11EC, true}, {"SecP384r1MLKEM1024", 0x11ED, true},
		{"SecP256r1MLKEM512", 0x11E9, true}, {"MLKEM512X25519", 0x11EA, true},
		{"curveSM2MLKEM768", 0x11EE, true}, {"MLKEM1024X448", 0x11EF, true},
		{"X25519Kyber768Draft00", 0x6399, false}, {"SecP256r1Kyber768Draft00", 0x639A, false},
		{"secp256r1", 0x0017, false}, {"secp384r1", 0x0018, false}, {"secp521r1", 0x0019, false},
		{"x25519", 0x001D, false}, {"x448", 0x001E, false},
		{"brainpoolP256r1tls13", 0x001F, false}, {"brainpoolP384r1tls13", 0x0020, false}, {"brainpoolP512r1tls13", 0x0021, false},
		{"ffdhe2048", 0x0100, false}, {"ffdhe3072", 0x0101, false}, {"ffdhe4096", 0x0102, false},
		{"ffdhe6144", 0x0103, false}, {"ffdhe8192", 0x0104, false},
	}
	require.Len(t, r.TLSGroups, len(cases), "every group in rules.yaml is pinned here")
	for _, tc := range cases {
		t.Run("IANA/"+tc.name, func(t *testing.T) {
			t.Parallel()
			g, ok := r.GroupByCode(tc.code)
			require.True(t, ok)
			assert.Equal(t, tc.name, g.Name)
			assert.Equal(t, tc.pqc, r.IsPQC(algo.KeyExchange{Kind: algo.KexGroup, Group: tc.name}))
			byName, ok := r.Group(tc.name)
			require.True(t, ok)
			assert.Equal(t, tc.code, byName.Code)
		})
	}
	_, ok := r.GroupByCode(0xFFFF)
	assert.False(t, ok)
	_, ok = r.Group("nope")
	assert.False(t, ok)
	assert.False(t, r.IsPQC(algo.KeyExchange{Kind: algo.KexDHE, Bits: 4096}))
}

func TestKeyExchange_Unrecognised(t *testing.T) {
	t.Parallel()
	r := load(t)
	assert.Equal(t, unknown, r.KeyExchange(algo.KeyExchange{Kind: algo.KexGroup, Group: "foo"}, cnsa2).Status)
	assert.Equal(t, unknown, r.KeyExchange(algo.KeyExchange{Kind: "psk"}, cnsa2).Status)
	assert.Equal(t, unknown, r.Cipher("ROT13", cnsa2).Status)
	assert.Equal(t, unknown, r.Hash("SHA-0", cnsa2).Status)
	assert.Equal(t, unknown, r.IKEGroup(99, cnsa2).Status)
	assert.Equal(t, unknown, r.SSHKexStatus("nope", cnsa2).Status)
}

// TestIdentifyOIDs pins the OIDs verified in DECISIONS D-003.
func TestIdentifyOIDs(t *testing.T) {
	t.Parallel()
	r := load(t)
	cases := []struct {
		oid    string
		family algo.Family
		param  string
	}{
		{"2.16.840.1.101.3.4.3.17", algo.FamilyMLDSA, "ML-DSA-44"},
		{"2.16.840.1.101.3.4.3.18", algo.FamilyMLDSA, "ML-DSA-65"},
		{"2.16.840.1.101.3.4.3.19", algo.FamilyMLDSA, "ML-DSA-87"},
		{"2.16.840.1.101.3.4.3.20", algo.FamilySLHDSA, "SLH-DSA-SHA2-128s"},
		{"2.16.840.1.101.3.4.3.31", algo.FamilySLHDSA, "SLH-DSA-SHAKE-256f"},
		{"2.16.840.1.101.3.4.3.32", algo.FamilyHashMLDSA, "HashML-DSA-44-with-SHA512"},
		{"2.16.840.1.101.3.4.3.34", algo.FamilyHashMLDSA, "HashML-DSA-87-with-SHA512"},
		{"2.16.840.1.101.3.4.3.35", algo.FamilyHashSLHDSA, "HashSLH-DSA-SHA2-128s-with-SHA256"},
		{"2.16.840.1.101.3.4.3.46", algo.FamilyHashSLHDSA, "HashSLH-DSA-SHAKE-256f-with-SHAKE256"},
		{"2.16.840.1.101.3.4.4.1", algo.FamilyMLKEM, "ML-KEM-512"},
		{"2.16.840.1.101.3.4.4.3", algo.FamilyMLKEM, "ML-KEM-1024"},
		{"1.2.840.113549.1.9.16.3.17", algo.FamilyLMSHSS, ""},
		{"1.3.6.1.5.5.7.6.34", algo.FamilyXMSS, ""},
		{"1.3.6.1.5.5.7.6.35", algo.FamilyXMSSMT, ""},
		{"1.3.6.1.5.5.7.6.37", algo.FamilyComposite, "MLDSA44-RSA2048-PSS-SHA256"},
		{"1.3.6.1.5.5.7.6.54", algo.FamilyComposite, "MLDSA87-ECDSA-P521-SHA512"},
		{"1.2.840.113549.1.1.1", algo.FamilyRSA, ""},
		{"1.2.840.10045.2.1", algo.FamilyECDSA, ""},
		{"1.3.101.112", algo.FamilyEd25519, ""},
		{"1.3.101.113", algo.FamilyEd448, ""},
		{"1.2.840.10040.4.1", algo.FamilyDSA, ""},
	}
	for _, tc := range cases {
		t.Run("CSOR/"+tc.oid, func(t *testing.T) {
			t.Parallel()
			e, ok := r.IdentifyKeyOID(tc.oid)
			require.True(t, ok)
			assert.Equal(t, tc.family, e.Family)
			assert.Equal(t, tc.param, e.Param)
		})
	}
	_, ok := r.IdentifyKeyOID("1.2.3.4")
	assert.False(t, ok)

	c, ok := r.IdentifyCurveOID("1.3.132.0.34")
	require.True(t, ok)
	assert.Equal(t, "P-384", c.Curve)
	assert.Equal(t, 384, c.Bits)
	_, ok = r.IdentifyCurveOID("1.2.3")
	assert.False(t, ok)
}

func TestIdentifyHashOID(t *testing.T) {
	t.Parallel()
	r := load(t)
	h, ok := r.IdentifyHashOID("2.16.840.1.101.3.4.2.2")
	require.True(t, ok)
	assert.Equal(t, "SHA-384", h)
	_, ok = r.IdentifyHashOID("1.2.3")
	assert.False(t, ok)
}

func TestIdentifySignatureOID(t *testing.T) {
	t.Parallel()
	r := load(t)
	cases := []struct {
		oid  string
		want algo.Signature
		ok   bool
	}{
		{"1.2.840.113549.1.1.12", algo.Signature{Name: "sha384WithRSAEncryption", Family: algo.FamilyRSA, Hash: "SHA-384"}, true},
		{"1.2.840.10045.4.3.3", algo.Signature{Name: "ecdsa-with-SHA384", Family: algo.FamilyECDSA, Hash: "SHA-384"}, true},
		{"1.2.840.113549.1.1.10", algo.Signature{Name: "RSASSA-PSS", Family: algo.FamilyRSA, Hash: "from_params"}, true},
		{"2.16.840.1.101.3.4.3.19", algo.Signature{Name: "ML-DSA-87", Family: algo.FamilyMLDSA, Param: "ML-DSA-87"}, true},
		{"1.3.6.1.5.5.7.6.49", algo.Signature{Name: "MLDSA87-ECDSA-P384-SHA512", Family: algo.FamilyComposite, Param: "MLDSA87-ECDSA-P384-SHA512"}, true},
		{"1.3.6.1.5.5.7.6.34", algo.Signature{Name: "XMSS", Family: algo.FamilyXMSS}, true},
		{"2.16.840.1.101.3.4.4.3", algo.Signature{Name: "unknown (2.16.840.1.101.3.4.4.3)", Family: algo.FamilyUnknown}, false},
		{"1.2.3.4", algo.Signature{Name: "unknown (1.2.3.4)", Family: algo.FamilyUnknown}, false},
	}
	for _, tc := range cases {
		t.Run("sigoid/"+tc.oid, func(t *testing.T) {
			t.Parallel()
			got, ok := r.IdentifySignatureOID(tc.oid)
			assert.Equal(t, tc.ok, ok)
			tc.want.OID = tc.oid
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSignatureClassification(t *testing.T) {
	t.Parallel()
	run(t, []check{
		{"sig/cnsa2/RSA-SHA-384", cnsa2, sig(algo.Signature{Family: algo.FamilyRSA, Hash: "SHA-384"}), pass},
		{"sig/cnsa2/RSA-SHA-256", cnsa2, sig(algo.Signature{Family: algo.FamilyRSA, Hash: "SHA-256"}), weak},
		{"sig/nist/ECDSA-SHA-256", nist, sig(algo.Signature{Family: algo.FamilyECDSA, Hash: "SHA-256"}), pass},
		{"sig/nist/RSA-SHA-1", nist, sig(algo.Signature{Family: algo.FamilyRSA, Hash: "SHA-1"}), weak},
		{"sig/cnsa2/ML-DSA-87", cnsa2, sig(algo.Signature{Family: algo.FamilyMLDSA, Param: "ML-DSA-87"}), pass},
		{"sig/cnsa2/ML-DSA-44", cnsa2, sig(algo.Signature{Family: algo.FamilyMLDSA, Param: "ML-DSA-44"}), pqcNP},
		{"sig/nist/DSA-SHA-256", nist, sig(algo.Signature{Family: algo.FamilyDSA, Hash: "SHA-256"}), weak},
		{"sig/cnsa2/DSA-SHA-1", cnsa2, sig(algo.Signature{Family: algo.FamilyDSA, Hash: "SHA-1"}), weak},
		{"sig/nist/Ed25519", nist, sig(algo.Signature{Family: algo.FamilyEd25519}), interim},
		{"sig/cnsa2/unrecognised", cnsa2, sig(algo.Signature{Family: algo.FamilyUnknown, Name: "x"}), unknown},
	})
}

func TestKey_WeakAndContext(t *testing.T) {
	t.Parallel()
	r := load(t)
	c := r.Key(algo.Key{Family: algo.FamilyRSA, Bits: 4096, Weak: true, WeakReason: "ROCA"}, nist, rules.ContextPKI)
	assert.Equal(t, weak, c.Status)
	assert.Contains(t, c.Note, "ROCA")
	// An unknown context falls back to pki.
	assert.Equal(t, pqcNP, r.Key(algo.Key{Family: algo.FamilyXMSS}, cnsa2, "firmware").Status)
	assert.Equal(t, na, r.Key(pqk(algo.FamilyMLKEM, "ML-KEM-1024"), cnsa2, rules.ContextPKI).Status)
	assert.Equal(t, pqcNP, r.Key(algo.Key{Family: algo.FamilyLMSHSS}, cnsa2, rules.ContextPKI).Status)
}

func TestSSHRules(t *testing.T) {
	t.Parallel()
	r := load(t)
	assert.Equal(t, pass, r.SSHKexStatus("mlkem1024-sha384", cnsa2).Status)
	assert.Equal(t, pqcNP, r.SSHKexStatus("mlkem1024nistp384-sha384", cnsa2).Status)
	assert.Equal(t, pqcNP, r.SSHKexStatus("sntrup761x25519-sha512", nist).Status)
}

func TestWorst(t *testing.T) {
	t.Parallel()
	r := load(t)
	assert.Equal(t, na, r.Worst())
	assert.Equal(t, pass, r.Worst(pass, na))
	assert.Equal(t, interim, r.Worst(pass, interim))
	assert.Equal(t, pqcNP, r.Worst(interim, pqcNP))
	assert.Equal(t, unknown, r.Worst(pqcNP, unknown))
	assert.Equal(t, weak, r.Worst(unknown, weak, pass))
	assert.Equal(t, unknown, r.Worst(pass, "BOGUS"), "an unrecognised status ranks as UNKNOWN")
	s := []rules.Status{pass, weak, interim}
	r.SortBySeverity(s)
	assert.Equal(t, []rules.Status{weak, interim, pass}, s)
}

func TestNotesAndSources(t *testing.T) {
	t.Parallel()
	r := load(t)
	assert.Contains(t, r.InterimNote(nist), "deprecated after 2030")
	assert.Contains(t, r.InterimNote(nist), "disallowed after 2035")
	assert.Contains(t, r.InterimNote(cnsa2), "CNSA 1.0")
	assert.Contains(t, r.SourceText("ADV-1"), "PP-26-4956 §1")
	assert.Equal(t, "nope", r.SourceText("nope"))
	assert.NotEmpty(t, r.Version)
}

func TestParseProfile(t *testing.T) {
	t.Parallel()
	p, err := rules.ParseProfile(" CNSA2 ")
	require.NoError(t, err)
	assert.Equal(t, cnsa2, p)
	_, err = rules.ParseProfile("fips")
	assert.Error(t, err)
}

func TestMustLoad(t *testing.T) {
	t.Parallel()
	assert.NotNil(t, rules.MustLoad())
}

// TestParse_RejectsInvalid checks that the loader enforces the data rules in CLAUDE.md.
func TestParse_RejectsInvalid(t *testing.T) {
	t.Parallel()
	base := `
rules_version: "x"
status_severity: [WEAK, UNKNOWN, PQC_NON_PROFILE, INTERIM, PASS, NOT_APPLICABLE]
interim_notes: {cnsa2: a, nist: b}
sources: {S: s}
`
	cases := []struct {
		name, doc, wantErr string
	}{
		{"unknown-field", base + "bogus: 1\n", "field bogus not found"},
		{"no-version", strings.Replace(base, `rules_version: "x"`, `rules_version: ""`, 1), "rules_version is empty"},
		{"severity-short", strings.Replace(base, "WEAK, UNKNOWN, ", "", 1), "status_severity must list"},
		{"severity-dup", strings.Replace(base, "WEAK, UNKNOWN,", "WEAK, WEAK,", 1), "missing UNKNOWN"},
		{"interim-note-missing", strings.Replace(base, "nist: b", "nist: \"\"", 1), "interim_notes has no text for profile nist"},
		{"missing-profile", base + "protocols: [{id: x, status: {cnsa2: PASS}, source: [S]}]\n", "no status for profile nist"},
		{"bad-status", base + "protocols: [{id: x, status: {cnsa2: OK, nist: PASS}, source: [S]}]\n", `unknown status "OK"`},
		{"bad-profile", base + "protocols: [{id: x, status: {cnsa2: PASS, nist: PASS, fips: PASS}, source: [S]}]\n", `unknown profile "fips"`},
		{"no-source", base + "ciphers: [{id: x, status: {cnsa2: PASS, nist: PASS}}]\n", "ciphers/x: no source"},
		{"bad-source", base + "hashes: [{id: x, status: {cnsa2: PASS, nist: PASS}, source: [Z]}]\n", `unknown source key "Z"`},
		{"dup-group", base + "tls_groups: [{code: 1, name: a, status: {cnsa2: PASS, nist: PASS}, source: [S]}, {code: 1, name: b, status: {cnsa2: PASS, nist: PASS}, source: [S]}]\n", "duplicate code"},
		{"dup-key-oid", base + "key_algorithm_oids: [{oid: 1.2, family: RSA, source: [S]}, {oid: 1.2, family: DSA, source: [S]}]\n", "duplicate 1.2"},
		{"sig-oid-family-clash", base + "key_algorithm_oids: [{oid: 1.2, family: RSA, source: [S]}]\nsignature_algorithm_oids: [{oid: 1.2, name: n, family: DSA, source: [S]}]\n", "is a RSA key OID"},
		{"key-both", base + "public_keys: [{family: RSA, status: {cnsa2: PASS, nist: PASS}, context: {pki: {cnsa2: PASS, nist: PASS}}, source: [S]}]\n", "not both"},
		{"key-bad-context", base + "public_keys: [{family: RSA, context: {web: {cnsa2: PASS, nist: PASS}}, source: [S]}]\n", `unknown context "web"`},
		{"kex-no-source", base + "tls12_key_exchange: [{kind: dhe, status: {cnsa2: PASS, nist: PASS}}]\n", "no source"},
		{"ike-no-source", base + "ike_groups: [{id: 1, name: g, status: {cnsa2: PASS, nist: PASS}}]\n", "no source"},
		{"ssh-no-source", base + "ssh_kex: [{name: k, status: {cnsa2: PASS, nist: PASS}}]\n", "no source"},
		{"key-oid-no-source", base + "key_algorithm_oids: [{oid: 1.2, family: RSA}]\n", "no source"},
		{"not-yaml", "\t:::", "decode"},
	}
	for _, tc := range cases {
		t.Run("loader/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := rules.Parse([]byte(tc.doc))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
	_, err := rules.Parse([]byte(base))
	require.NoError(t, err, "the minimal document is valid")
}
