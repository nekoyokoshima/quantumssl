package tlsprobe

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// selfChain makes a two-certificate chain (leaf, root) for one key type.
func selfChain(t *testing.T, newKey func() (crypto.Signer, error)) tls.Certificate {
	t.Helper()
	rk, err := newKey()
	require.NoError(t, err)
	lk, err := newKey()
	require.NoError(t, err)
	now := time.Now()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sim root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootT, rootT, rk.Public(), rk)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "sim leaf"}, DNSNames: []string{"sim.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafT, root, lk.Public(), rk)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{leafDER, rootDER}, PrivateKey: lk}
}

func mldsaKey() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) }
func ed25519Key() (crypto.Signer, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return k, err
}

// chainServer is a TLS 1.3-only crypto/tls server with the given certificates. crypto/tls picks
// the first certificate that fits the client's signature_algorithms.
func chainServer(t *testing.T, certs ...tls.Certificate) *simServer {
	_, cfg := testChain(t, false)
	cfg.Certificates = certs
	cfg.MinVersion = tls.VersionTLS13
	return &simServer{tls13: true, groups13: []uint16{0x11ED}, suites13: []uint16{0x1302}, chain: certs[0].Certificate, goServer: cfg}
}

func kinds(r *Result) []string {
	var out []string
	for _, c := range r.Chains {
		k := c.Kind
		if c.SameAs != "" {
			k += "=" + c.SameAs
		}
		out = append(out, k)
	}
	return out
}

// TestScan_ChainsPerClient covers D-070 / D-085: one handshake per client view, and the chain
// each profile is graded on.
func TestScan_ChainsPerClient(t *testing.T) {
	t.Parallel()
	_, rsaCfg := testChain(t, false)
	rsaCert := rsaCfg.Certificates[0]
	cases := []struct {
		name      string
		certs     []tls.Certificate
		kinds     []string
		cnsa2     string
		nist      string
		nistNote  bool
		probeNote string
	}{
		{"ML-DSA and RSA certificates", []tls.Certificate{selfChain(t, mldsaKey), rsaCert},
			[]string{"ml-dsa", "browser=ml-dsa", "classical"}, "ml-dsa", "browser", false, ""},
		{"RSA only", []tls.Certificate{rsaCert},
			[]string{"browser"}, "browser", "browser", false, "No ML-DSA certificate"},
		{"ML-DSA only", []tls.Certificate{selfChain(t, mldsaKey)},
			[]string{"ml-dsa", "browser=ml-dsa"}, "ml-dsa", "browser", false, ""},
		{"Ed25519 only (no Chrome scheme)", []tls.Certificate{selfChain(t, ed25519Key)},
			[]string{"any"}, "any", "any", true, "Chrome's signature_algorithms did not complete"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, _, err := simScan(t, chainServer(t, tc.certs...), nil)
			require.NoError(t, err)
			assert.Equal(t, tc.kinds, kinds(res))
			c, note, ok := res.ChainFor(rules.CNSA2)
			require.True(t, ok)
			assert.Equal(t, tc.cnsa2, c.Kind)
			assert.Empty(t, note)
			c, note, ok = res.ChainFor(rules.NIST)
			require.True(t, ok)
			assert.Equal(t, tc.nist, c.Kind)
			assert.Equal(t, tc.nistNote, note != "", note)
			assert.Equal(t, res.Chains[0].Chain, res.Chain, "Chain is the first collected chain")
			if tc.probeNote != "" {
				assert.Contains(t, joinNotes(res), tc.probeNote)
			}
		})
	}
}

func joinNotes(r *Result) string {
	out := ""
	for _, n := range r.Notes {
		out += n + "\n"
	}
	return out
}

func TestChainFor_Empty(t *testing.T) {
	t.Parallel()
	_, _, ok := (&Result{}).ChainFor(rules.NIST)
	assert.False(t, ok)
}

// TestClientViews pins the signature_algorithms lists to their sources (tls_clients.yaml,
// D-085), and the classical view derived from them.
func TestClientViews(t *testing.T) {
	t.Parallel()
	s := &scanner{o: Options{Rules: rules.MustLoad()}}
	mldsa, chrome := s.clientSchemes(rules.ClientMLDSA), s.clientSchemes(rules.ClientChrome)
	assert.Equal(t, []uint16{0x0906, 0x0905, 0x0904}, mldsa)
	assert.Equal(t, []uint16{0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}, chrome)
	assert.Equal(t, []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}, without(chrome, mldsa))
	c, ok := rules.MustLoad().TLSClient(rules.ClientChrome)
	require.True(t, ok)
	assert.Equal(t, "Chrome 150", c.MLDSADefaultSince)
	assert.Equal(t, "9fff907a3d4b6615c200a6f5fca5edcdd307dc28", c.ChromiumCommit)
}
