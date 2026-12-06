package certs

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

func firstDER(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "certs", name)) // #nosec G304 -- fixture
	require.NoError(t, err)
	blk, _ := pem.Decode(b)
	require.NotNil(t, blk)
	return blk.Bytes
}

// TestParseRaw_Truncated: every prefix of a real certificate is rejected without panicking.
func TestParseRaw_Truncated(t *testing.T) {
	t.Parallel()
	der := firstDER(t, "rsa3072.pem")
	for n := 0; n < len(der); n++ {
		_, err := parseRaw(der[:n])
		require.Error(t, err, "prefix of %d bytes", n)
	}
	_, err := parseRaw(append(append([]byte{}, der...), 0x00))
	require.Error(t, err, "trailing data")
}

// TestParseRaw_Corrupted flips each byte of the TBS header region; the parser must not panic.
func TestParseRaw_Corrupted(t *testing.T) {
	t.Parallel()
	der := firstDER(t, "p384.pem")
	r := rules.MustLoad()
	for i := 0; i < 400 && i < len(der); i++ {
		c := append([]byte{}, der...)
		c[i] ^= 0xff
		_, _ = Parse(c, r) // must not panic
	}
}

func TestIdentifyKey_EdgeCases(t *testing.T) {
	t.Parallel()
	r := rules.MustLoad()
	oid := func(s string) []byte {
		// encode the dotted OID's body the way parseRaw hands it over
		switch s {
		case "lms":
			return []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x11}
		case "ec":
			return []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
		case "dsa":
			return []byte{0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01}
		case "rsa":
			return []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
		}
		return []byte{0x2a, 0x03}
	}
	cases := []struct {
		name string
		raw  raw
		want algo.Key
	}{
		{"LMS (L=1)", raw{keyOID: oid("lms"), keyBits: []byte{0, 0, 0, 1, 9, 9}}, algo.Key{Family: algo.FamilyLMSHSS, Param: "LMS", OID: "1.2.840.113549.1.9.16.3.17"}},
		{"HSS (L=2)", raw{keyOID: oid("lms"), keyBits: []byte{0, 0, 0, 2, 9, 9}}, algo.Key{Family: algo.FamilyLMSHSS, Param: "HSS", OID: "1.2.840.113549.1.9.16.3.17"}},
		{"LMS-HSS too short", raw{keyOID: oid("lms"), keyBits: []byte{0}}, algo.Key{Family: algo.FamilyLMSHSS, OID: "1.2.840.113549.1.9.16.3.17"}},
		{"EC unknown curve", raw{keyOID: oid("ec"), keyParams: []byte{0x06, 0x02, 0x2a, 0x03}}, algo.Key{Family: algo.FamilyECDSA, Curve: "unknown", OID: "1.2.840.10045.2.1"}},
		{"EC no params", raw{keyOID: oid("ec")}, algo.Key{Family: algo.FamilyECDSA, Curve: "unknown", OID: "1.2.840.10045.2.1"}},
		{"DSA inherited params", raw{keyOID: oid("dsa")}, algo.Key{Family: algo.FamilyDSA, OID: "1.2.840.10040.4.1"}},
		{"RSA bad key", raw{keyOID: oid("rsa"), keyBits: []byte{0x01}}, algo.Key{Family: algo.FamilyRSA, OID: "1.2.840.113549.1.1.1"}},
		{"unknown OID", raw{keyOID: oid("x")}, algo.Key{Family: algo.FamilyUnknown, OID: "1.2.3"}},
	}
	for _, c := range cases {
		t.Run("identify/"+c.name, func(t *testing.T) {
			t.Parallel()
			rw := c.raw
			assert.Equal(t, c.want, identifyKey(&rw, r))
		})
	}
	assert.Equal(t, "", oidString([]byte{0x80}), "invalid OID body")
	assert.Equal(t, "(unparseable name)", nameString([]byte{0x01}))
}

func TestPSSHash_Defaults(t *testing.T) {
	t.Parallel()
	r := rules.MustLoad()
	assert.Equal(t, "SHA-1", pssHash(nil, r), "absent parameters mean SHA-1 (RFC 4055)")
	assert.Equal(t, "SHA-1", pssHash([]byte{0x30, 0x00}, r), "empty parameters mean SHA-1")
	assert.Equal(t, "unknown", pssHash([]byte{0x30, 0x02, 0xa0, 0x00}, r))
	assert.Equal(t, "unknown", pssHash([]byte{0x30, 0x06, 0xa0, 0x04, 0x30, 0x02, 0x06, 0x00}, r), "unknown hash OID")
}

func TestVerifySLHDSA_Tampered(t *testing.T) {
	t.Parallel()
	r := rules.MustLoad()
	b, err := os.ReadFile(filepath.Join("testdata", "certs", "slhdsa.pem"))
	require.NoError(t, err)
	leafBlk, rest := pem.Decode(b)
	interBlk, _ := pem.Decode(rest)
	leaf, err := Parse(leafBlk.Bytes, r)
	require.NoError(t, err)
	inter, err := Parse(interBlk.Bytes, r)
	require.NoError(t, err)
	require.Equal(t, sigOK, checkSignature(leaf, inter))

	bad := *leaf
	bad.sigValue = append([]byte{}, leaf.sigValue...)
	bad.sigValue[10] ^= 0x01
	assert.Equal(t, sigInvalid, checkSignature(&bad, inter))

	wrongParam := *inter
	wrongParam.Key.Param = "SLH-DSA-SHA2-256s"
	assert.Equal(t, sigInvalid, checkSignature(leaf, &wrongParam))

	unknownParam := *leaf
	unknownParam.Signature.Param = "SLH-DSA-NOPE"
	unknownIssuer := *inter
	unknownIssuer.Key.Param = "SLH-DSA-NOPE"
	assert.Equal(t, sigUnsupported, checkSignature(&unknownParam, &unknownIssuer))

	badKey := *inter
	badKey.spkiKey = []byte{1, 2, 3}
	assert.Equal(t, sigInvalid, checkSignature(leaf, &badKey))

	notCA := *inter
	notCA.IsCA = false
	assert.Equal(t, sigInvalid, checkSignature(leaf, &notCA))

	// Signatures crypto/x509 cannot check without a parsed certificate are unsupported.
	noX := *leaf
	noX.X509 = nil
	noX.Signature.Family = algo.FamilyECDSA
	assert.Equal(t, sigUnsupported, checkSignature(&noX, inter))
}
