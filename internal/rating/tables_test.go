package rating_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// Every row of spec/pqc-rating-guide.md §§3.2-3.5, both profiles. Case names are
// "<section>/<profile>/<row>".

func TestProtocolScore(t *testing.T) {
	t.Parallel()
	e := engine(t)
	cases := []struct {
		name    string
		profile rating.Profile
		id      string
		want    int
	}{
		{"3.2/cnsa2/SSL 2.0", cnsa2, algo.SSL2, 0}, {"3.2/nist/SSL 2.0", nist, algo.SSL2, 0},
		{"3.2/cnsa2/SSL 3.0", cnsa2, algo.SSL3, 0}, {"3.2/nist/SSL 3.0", nist, algo.SSL3, 0},
		{"3.2/cnsa2/TLS 1.0", cnsa2, algo.TLS10, 20}, {"3.2/nist/TLS 1.0", nist, algo.TLS10, 20},
		{"3.2/cnsa2/TLS 1.1", cnsa2, algo.TLS11, 20}, {"3.2/nist/TLS 1.1", nist, algo.TLS11, 20},
		{"3.2/cnsa2/TLS 1.2", cnsa2, algo.TLS12, 80}, {"3.2/nist/TLS 1.2", nist, algo.TLS12, 80},
		{"3.2/cnsa2/TLS 1.3", cnsa2, algo.TLS13, 100}, {"3.2/nist/TLS 1.3", nist, algo.TLS13, 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := e.ProtocolScore(tc.profile, tc.id)
			require.True(t, ok)
			require.Equal(t, tc.want, got)
		})
	}
	_, ok := e.ProtocolScore(cnsa2, "dtls1.3")
	require.False(t, ok)
}

func TestKeyExchangeScore(t *testing.T) {
	t.Parallel()
	e := engine(t)
	g := func(n string) algo.KeyExchange { return algo.KeyExchange{Kind: algo.KexGroup, Group: n} }
	k := func(kind string, bits int) algo.KeyExchange { return algo.KeyExchange{Kind: kind, Bits: bits} }
	type row struct {
		label      string
		kex        algo.KeyExchange
		cnsa, nist int
	}
	rows := []row{
		{"MLKEM1024", g("MLKEM1024"), 100, 100},
		{"SecP384r1MLKEM1024", g("SecP384r1MLKEM1024"), 90, 100},
		{"X25519MLKEM768", g("X25519MLKEM768"), 80, 100},
		{"SecP256r1MLKEM768", g("SecP256r1MLKEM768"), 80, 100},
		{"MLKEM768", g("MLKEM768"), 80, 100},
		{"MLKEM1024X448 (D-002)", g("MLKEM1024X448"), 80, 100},
		{"curveSM2MLKEM768 (D-002)", g("curveSM2MLKEM768"), 80, 100},
		{"MLKEM512", g("MLKEM512"), 70, 90},
		{"SecP256r1MLKEM512 (D-002)", g("SecP256r1MLKEM512"), 70, 90},
		{"MLKEM512X25519 (D-002)", g("MLKEM512X25519"), 70, 90},
		{"ECDHE P-384", g("secp384r1"), 60, 60},
		{"ECDHE P-521", g("secp521r1"), 60, 60},
		{"DHE 3072 ffdhe3072", g("ffdhe3072"), 60, 60},
		{"DHE 4096 ffdhe4096", g("ffdhe4096"), 60, 60},
		{"DHE 8192 ffdhe8192", g("ffdhe8192"), 60, 60},
		{"DHE 3072 TLS 1.2", k(algo.KexDHE, 3072), 60, 60},
		{"RSA key transport 3072", k(algo.KexRSATransport, 3072), 60, 60},
		{"RSA key transport 4096", k(algo.KexRSATransport, 4096), 60, 60},
		{"ECDHE x25519", g("x25519"), 40, 60},
		{"ECDHE x448", g("x448"), 40, 60},
		{"ECDHE P-256", g("secp256r1"), 40, 60},
		{"DHE 2048 ffdhe2048", g("ffdhe2048"), 40, 60},
		{"DHE 2048 TLS 1.2", k(algo.KexDHE, 2048), 40, 60},
		{"DHE 3071 TLS 1.2 (D-034)", k(algo.KexDHE, 3071), 40, 60},
		{"RSA key transport 2048", k(algo.KexRSATransport, 2048), 40, 60},
		{"Kyber draft 0x6399 is classical", g("X25519Kyber768Draft00"), 40, 60},
		{"Kyber draft 0x639A is classical", g("SecP256r1Kyber768Draft00"), 40, 60},
		{"DHE 1024", k(algo.KexDHE, 1024), 20, 20},
		{"DHE 2047", k(algo.KexDHE, 2047), 20, 20},
		{"RSA key transport 1024 (D-034)", k(algo.KexRSATransport, 1024), 20, 20},
		{"brainpoolP256r1", g("brainpoolP256r1tls13"), 20, 20},
		{"brainpoolP512r1", g("brainpoolP512r1tls13"), 20, 20},
		{"other curve", k(algo.KexECDHEOtherCurve, 0), 20, 20},
		{"fixed-subgroup DH (IKE 22-24)", k(algo.KexDHEFixedSubgroup, 2048), 20, 20},
		{"anonymous", k(algo.KexAnonymous, 0), 0, 0},
		{"export", k(algo.KexExport, 512), 0, 0},
		{"NULL", k(algo.KexNull, 0), 0, 0},
		{"known weak key", k(algo.KexWeakKey, 2048), 0, 0},
		{"DH below 1024", k(algo.KexDHE, 768), 0, 0},
		{"RSA key transport below 1024 (D-034)", k(algo.KexRSATransport, 512), 0, 0},
	}
	for _, r := range rows {
		for _, pc := range []struct {
			p    rating.Profile
			want int
		}{{cnsa2, r.cnsa}, {nist, r.nist}} {
			t.Run("3.3/"+string(pc.p)+"/"+r.label, func(t *testing.T) {
				t.Parallel()
				got, ok := e.KeyExchangeScore(pc.p, r.kex)
				require.True(t, ok)
				require.Equal(t, pc.want, got)
			})
		}
	}
	_, ok := e.GroupScore(cnsa2, "unknown-group")
	require.False(t, ok)
	got, ok := e.GroupScore(cnsa2, "MLKEM1024")
	require.True(t, ok)
	require.Equal(t, 100, got)
}

func TestKeyScore(t *testing.T) {
	t.Parallel()
	e := engine(t)
	type row struct {
		label      string
		key        algo.Key
		cnsa, nist int
	}
	rows := []row{
		{"ML-DSA-87", mldsa("ML-DSA-87"), 100, 100},
		{"ML-DSA-65", mldsa("ML-DSA-65"), 80, 100},
		{"ML-DSA-44", mldsa("ML-DSA-44"), 80, 100},
		{"SLH-DSA", algo.Key{Family: algo.FamilySLHDSA, Param: "SLH-DSA-SHA2-128s"}, 80, 100},
		{"HashML-DSA (D-015)", algo.Key{Family: algo.FamilyHashMLDSA, Param: "HashML-DSA-87-with-SHA512"}, 80, 100},
		{"HSS (D-015)", algo.Key{Family: algo.FamilyLMSHSS, Param: "HSS"}, 80, 100},
		{"XMSSMT (D-015)", algo.Key{Family: algo.FamilyXMSSMT}, 80, 100},
		{"composite (D-016)", algo.Key{Family: algo.FamilyComposite, Param: "MLDSA87-ECDSA-P384-SHA512"}, 80, 80},
		{"ECDSA P-384", ecKey("P-384"), 60, 60},
		{"ECDSA P-521", ecKey("P-521"), 60, 60},
		{"RSA 3072", rsaKey(3072), 60, 60},
		{"RSA 4096", rsaKey(4096), 60, 60},
		{"RSA 2048", rsaKey(2048), 40, 60},
		{"RSA 3071 (D-034)", rsaKey(3071), 40, 60},
		{"ECDSA P-256", ecKey("P-256"), 40, 60},
		{"Ed25519", algo.Key{Family: algo.FamilyEd25519}, 40, 60},
		{"Ed448", algo.Key{Family: algo.FamilyEd448}, 40, 60},
		{"DSA", algo.Key{Family: algo.FamilyDSA, Bits: 2048}, 20, 20},
		{"other curve", ecKey("brainpoolP256r1"), 20, 20},
		{"RSA 1024", rsaKey(1024), 0, 0},
		{"known weak key", algo.Key{Family: algo.FamilyRSA, Bits: 4096, Weak: true}, 0, 0},
	}
	for _, r := range rows {
		for _, pc := range []struct {
			p    rating.Profile
			want int
		}{{cnsa2, r.cnsa}, {nist, r.nist}} {
			t.Run("3.4-key/"+string(pc.p)+"/"+r.label, func(t *testing.T) {
				t.Parallel()
				got, ok := e.KeyScore(pc.p, r.key)
				require.True(t, ok)
				require.Equal(t, pc.want, got)
			})
		}
	}
	_, ok := e.KeyScore(cnsa2, algo.Key{Family: "FN-DSA"})
	require.False(t, ok)
}

func TestSignatureScore(t *testing.T) {
	t.Parallel()
	e := engine(t)
	type row struct {
		label      string
		sig        algo.Signature
		cnsa, nist int
	}
	rows := []row{
		{"ML-DSA-87", sigMLDSA("ML-DSA-87"), 100, 100},
		{"ML-DSA-65", sigMLDSA("ML-DSA-65"), 80, 100},
		{"ML-DSA-44", sigMLDSA("ML-DSA-44"), 80, 100},
		{"SLH-DSA", algo.Signature{Family: algo.FamilySLHDSA, Param: "SLH-DSA-SHAKE-256s"}, 80, 100},
		{"XMSS (D-015)", algo.Signature{Family: algo.FamilyXMSS}, 80, 100},
		{"composite (D-016)", algo.Signature{Family: algo.FamilyComposite}, 80, 80},
		{"RSA SHA-384", sigRSA("SHA-384"), 60, 60},
		{"RSA SHA-512", sigRSA("SHA-512"), 60, 60},
		{"ECDSA SHA-384", sigEC("SHA-384"), 60, 60},
		{"ECDSA SHA-512", sigEC("SHA-512"), 60, 60},
		{"RSA SHA-256", sigRSA("SHA-256"), 40, 60},
		{"ECDSA SHA-256", sigEC("SHA-256"), 40, 60},
		{"RSA SHA-224 (D-036)", sigRSA("SHA-224"), 40, 60},
		{"Ed25519", algo.Signature{Family: algo.FamilyEd25519}, 40, 60},
		{"Ed448", algo.Signature{Family: algo.FamilyEd448}, 40, 60},
		{"RSA SHA-1", sigRSA("SHA-1"), 20, 20},
		{"ECDSA SHA-1", sigEC("SHA-1"), 20, 20},
		{"DSA (D-036)", algo.Signature{Family: algo.FamilyDSA, Hash: "SHA-256"}, 20, 20},
		{"RSA MD5", sigRSA("MD5"), 0, 0},
		{"RSA MD2", sigRSA("MD2"), 0, 0},
	}
	for _, r := range rows {
		for _, pc := range []struct {
			p    rating.Profile
			want int
		}{{cnsa2, r.cnsa}, {nist, r.nist}} {
			t.Run("3.4-sig/"+string(pc.p)+"/"+r.label, func(t *testing.T) {
				t.Parallel()
				got, ok := e.SignatureScore(pc.p, r.sig, nil)
				require.True(t, ok)
				require.Equal(t, pc.want, got)
			})
		}
	}
	_, ok := e.SignatureScore(cnsa2, algo.Signature{Family: algo.FamilyUnknown}, nil)
	require.False(t, ok)
}

// TestSignatureScore_CappedBySignerKey checks D-035: an RSA/ECDSA signature scores no higher
// than the key that made it; PQC signatures already fix their parameter set.
func TestSignatureScore_CappedBySignerKey(t *testing.T) {
	t.Parallel()
	e := engine(t)
	cases := []struct {
		name    string
		profile rating.Profile
		sig     algo.Signature
		signer  algo.Key
		want    int
	}{
		{"D-035/cnsa2/SHA-384 by RSA 2048", cnsa2, sigRSA("SHA-384"), rsaKey(2048), 40},
		{"D-035/cnsa2/SHA-384 by RSA 4096", cnsa2, sigRSA("SHA-384"), rsaKey(4096), 60},
		{"D-035/nist/SHA-384 by RSA 2048", nist, sigRSA("SHA-384"), rsaKey(2048), 60},
		{"D-035/cnsa2/SHA-384 by P-256", cnsa2, sigEC("SHA-384"), ecKey("P-256"), 40},
		{"D-035/cnsa2/SHA-256 by RSA 1024", cnsa2, sigRSA("SHA-256"), rsaKey(1024), 0},
		{"D-035/cnsa2/ML-DSA-87 ignores signer row", cnsa2, sigMLDSA("ML-DSA-87"), mldsa("ML-DSA-87"), 100},
		{"D-035/cnsa2/unknown signer key is ignored", cnsa2, sigRSA("SHA-384"), algo.Key{Family: "?"}, 60},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := e.SignatureScore(tc.profile, tc.sig, &tc.signer)
			require.True(t, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestCipherScore(t *testing.T) {
	t.Parallel()
	e := engine(t)
	type row struct {
		id         string
		cnsa, nist int
	}
	rows := []row{
		{"AES-256-GCM", 100, 100},
		{"CHACHA20-POLY1305", 80, 80},
		{"AES-256-CBC", 80, 100}, {"AES-256-CCM", 80, 100}, {"CAMELLIA-256", 80, 100}, {"ARIA-256", 80, 100},
		{"AES-128-GCM", 60, 80}, {"AES-128-CBC", 60, 80}, {"AES-128-CCM", 60, 80},
		{"CAMELLIA-128", 60, 80}, {"ARIA-128", 60, 80}, {"SEED", 60, 80},
		{"ASCON-AEAD128", 60, 80},
		{"3DES-EDE", 20, 20}, {"IDEA", 20, 20}, {"RC4", 20, 20}, {"DES", 20, 20}, {"EXPORT", 20, 20},
		{"NULL", 0, 0},
	}
	for _, r := range rows {
		for _, pc := range []struct {
			p    rating.Profile
			want int
		}{{cnsa2, r.cnsa}, {nist, r.nist}} {
			t.Run("3.5/"+string(pc.p)+"/"+r.id, func(t *testing.T) {
				t.Parallel()
				got, ok := e.CipherScore(pc.p, r.id)
				require.True(t, ok)
				require.Equal(t, pc.want, got)
			})
		}
	}
	_, ok := e.CipherScore(cnsa2, "ROT13")
	require.False(t, ok)
}

// TestCategoryMethods checks the combining rules: best+worst/2 (§3.2, §3.3, §3.5), min (§3.4),
// and "a zero in any category makes the overall score zero" (§1).
func TestCategoryMethods(t *testing.T) {
	t.Parallel()
	ep := perfect()
	ep.Protocols = []string{algo.TLS13, algo.TLS12}
	ep.KeyExchanges = groups("MLKEM1024", "x25519")
	ep.Ciphers = []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}
	res := rate(t, ep, cnsa2)
	scores := map[string]int{}
	for _, c := range res.Categories {
		scores[c.Name] = c.Score
	}
	require.Equal(t, map[string]int{"protocol": 9000, "key_exchange": 7000, "authentication": 10000, "cipher": 8000}, scores)
	require.Equal(t, "83.5", res.Score.String()) // 22.5 + 21 + 20 + 20

	ep = perfect()
	ep.Cert.Leaf = rsaKey(1024) // 0 in authentication
	res = rate(t, ep, cnsa2)
	require.Equal(t, rating.Score(0), res.Score, "§1: zero in any category means zero overall")
	require.Equal(t, "F", res.ScoreGrade)
}

func TestScoreString(t *testing.T) {
	t.Parallel()
	cases := map[rating.Score]string{0: "0", 625000: "62.5", 800000: "80", 922500: "92.25", 10001: "1.0001"}
	for s, want := range cases {
		require.Equal(t, want, s.String())
		b, err := s.MarshalJSON()
		require.NoError(t, err)
		require.Equal(t, want, string(b))
	}
	require.Equal(t, rating.Score(800000), rating.FromPoints(80))
	for _, s := range []string{"0", "62.5", "92.25", "1.0001", "100"} {
		var got rating.Score
		require.NoError(t, got.UnmarshalJSON([]byte(s)))
		require.Equal(t, s, got.String(), "round trip")
	}
	var bad rating.Score
	require.Error(t, bad.UnmarshalJSON([]byte("1.23456")))
	require.Error(t, bad.UnmarshalJSON([]byte("x")))
	require.Error(t, bad.UnmarshalJSON([]byte("1.x")))
}
