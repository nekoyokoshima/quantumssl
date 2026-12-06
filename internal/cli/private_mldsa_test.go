package cli_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/cli"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// hierarchy issues root -> leaf (localhost, 127.0.0.1, OCSP URL) for one key type.
func hierarchy(t *testing.T, name string, newKey func() (crypto.Signer, error)) (root, leaf []byte, leafKey crypto.Signer) {
	t.Helper()
	rk, err := newKey()
	require.NoError(t, err)
	lk, err := newKey()
	require.NoError(t, err)
	rootT := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " root"},
		NotBefore: testNow.Add(-48 * time.Hour), NotAfter: testNow.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root, err = x509.CreateCertificate(rand.Reader, rootT, rootT, rk.Public(), rk)
	require.NoError(t, err)
	rc, err := x509.ParseCertificate(root)
	require.NoError(t, err)
	leafT := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name + " leaf"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.AddDate(0, 3, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer: []string{"http://ocsp.test.invalid/"},
	}
	leaf, err = x509.CreateCertificate(rand.Reader, leafT, rc, lk.Public(), rk)
	require.NoError(t, err)
	return root, leaf, lk
}

// TestTLS_PrivateMLDSAChain: the server's ML-DSA-87 chain ends at a private (enterprise) root,
// and its classical chain at a root the machine trusts. Scanned without --ca-bundle, the
// graded nist chain (Chrome's view, which gets ML-DSA first; D-085) is T with its "if trusted"
// grade shown, while the classical chain from the third probe is reported as trusted.
func TestTLS_PrivateMLDSAChain(t *testing.T) {
	t.Parallel()
	mlRoot, mlLeaf, mlKey := hierarchy(t, "enterprise ML-DSA-87", func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA87()) })
	ecRoot, ecLeaf, ecKey := hierarchy(t, "classical P-384", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) })
	srv := &goTLSServer{cfg: &tls.Config{
		// crypto/tls picks the first certificate that fits the client's signature_algorithms.
		Certificates: []tls.Certificate{
			{Certificate: [][]byte{mlLeaf, mlRoot}, PrivateKey: mlKey}, // the enterprise root is sent but not trusted
			{Certificate: [][]byte{ecLeaf}, PrivateKey: ecKey},
		},
		MinVersion: tls.VersionTLS13,
	}}
	run := func(format string) string {
		var out, errb bytes.Buffer
		app := &cli.App{
			Stdout: &out, Stderr: &errb,
			Getenv:     func(string) string { return "" },
			Now:        func() time.Time { return testNow },
			IsTerminal: func() bool { return false },
			ProbeOptions: func(o *tlsprobe.Options) {
				o.Rate, o.TicketWindow, o.Now, o.Dialer = -1, 300*time.Millisecond, time.Now, srv
			},
			// No --ca-bundle: the classical root stands in for one in the OS trust store.
			TrustOptions: func(o *certs.TrustOptions) {
				o.Extra = append(o.Extra, certs.ExtraAnchors{Label: certs.SystemLabel,
					PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecRoot})})
			},
		}
		code := app.Run(context.Background(), []string{"tls", "--i-am-authorized", "--yes", "--profile", "nist", "--format", format, "127.0.0.1"})
		srv.wg.Wait()
		require.Equal(t, cli.ExitOK, code, errb.String())
		return out.String()
	}

	rep := decode(t, run("json"))
	require.Len(t, rep.Items, 1)
	it := rep.Items[0]
	require.NotNil(t, it.Result, it.Error)
	assert.Equal(t, "browser", it.ChainKind, "nist grades Chrome's view")
	assert.Equal(t, "ML-DSA-87", it.Chain[0].Key, "Chrome lists ML-DSA first, so it gets the ML-DSA chain")
	assert.Equal(t, "untrusted", string(it.Trust.Status))
	assert.Equal(t, "T", it.Result.Grade)
	// If the enterprise root were trusted, by hand (nist): protocol 100, key exchange
	// (100+60)/2 = 80 (Go also accepts classical groups), authentication 100 (ML-DSA-87),
	// cipher (100+80)/2 = 90: 25 + 24 + 20 + 22.5 = 91.5 (A); R7 caps it at A-.
	assert.Equal(t, "91.5", it.Result.Score.String())
	assert.Equal(t, "A-", it.Result.IfTrustedGrade)
	assert.Equal(t, []string{"R7"}, it.Result.CapIDs())
	assert.Contains(t, it.Result.Inspection[0].ID, "CI-UNTRUSTED")

	var classical *struct{ status, anchor, key string }
	kinds := []string{}
	for _, sc := range it.AlsoServed {
		kinds = append(kinds, sc.Kind+"/"+sc.SameAs)
		if sc.Kind == "classical" {
			require.NotNil(t, sc.Trust)
			classical = &struct{ status, anchor, key string }{string(sc.Trust.Status), sc.Trust.Anchor, sc.Chain[0].Key}
		}
	}
	assert.Equal(t, []string{"ml-dsa/browser", "classical/"}, kinds)
	require.NotNil(t, classical, "the third probe's classical chain is reported")
	assert.Equal(t, "trusted", classical.status)
	assert.Contains(t, classical.anchor, certs.SystemLabel)
	assert.Equal(t, "ECDSA P-384", classical.key)

	text := run("text")
	assert.Contains(t, text, "Grade: T ")
	assert.Contains(t, text, "if trusted: A-")
	assert.True(t, strings.Contains(text, "Also served (what a client without ML-DSA gets), not graded") &&
		strings.Contains(text, "Trust: Trusted, anchor CN=classical P-384 root (operating system trust store)"), text)
}
