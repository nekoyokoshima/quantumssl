package certs_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// pki is an in-memory CA with one leaf, for revocation tests. Nothing touches the network: an
// httptest server answers OCSP and CRL requests.
type pki struct {
	caKey   *ecdsa.PrivateKey
	ca      *x509.Certificate
	leaf    *x509.Certificate
	pemData []byte
	roots   []byte
}

func newPKI(t *testing.T, ocspURL, crlURL string) *pki {
	t.Helper()
	var o, c []string
	if ocspURL != "" {
		o = []string{ocspURL}
	}
	if crlURL != "" {
		c = []string{crlURL}
	}
	return newPKIURLs(t, o, c)
}

// newPKIURLs is newPKI with any number of OCSP and CRL URLs in the leaf.
func newPKIURLs(t *testing.T, ocspURLs, crlURLs []string) *pki {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rev CA"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	lt := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "rev.test"}, DNSNames: []string{"rev.test"},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}
	lt.OCSPServer, lt.CRLDistributionPoints = ocspURLs, crlURLs
	leafDER, err := x509.CreateCertificate(rand.Reader, lt, ca, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	p := &pki{caKey: caKey, ca: ca, leaf: leaf}
	p.pemData = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	p.roots = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return p
}

func (p *pki) assess(t *testing.T, client *http.Client) *certs.Assessment {
	t.Helper()
	r := testRules(t)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "rev", PEM: p.roots}}})
	require.NoError(t, err)
	b, err := certs.ParseBytes("rev.pem", p.pemData, cliOpts)
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: ts, Now: fixedClock, Revocation: checker(t, certs.RevocationConfig{Client: client})})
	require.NoError(t, err)
	return a
}

// server answers OCSP with status (or an HTTP error) and CRLs listing `revoked` serials.
type server struct {
	p          *pki
	ocspStatus int // ocsp.Good, ocsp.Revoked, ocsp.Unknown, or -1 for HTTP 500
	revoked    []*big.Int
	crlStale   bool
	huge       bool
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/ocsp"):
		if s.ocspStatus < 0 {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		body, _ := io.ReadAll(r.Body)
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		resp, _ := ocsp.CreateResponse(s.p.ca, s.p.ca, ocsp.Response{Status: s.ocspStatus, SerialNumber: req.SerialNumber,
			ThisUpdate: testNow.Add(-time.Minute), NextUpdate: testNow.Add(time.Hour), RevokedAt: testNow.Add(-time.Minute)}, crypto.Signer(s.p.caKey))
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(resp)
	case strings.HasPrefix(r.URL.Path, "/crl"):
		if s.huge {
			_, _ = w.Write(make([]byte, 21<<20))
			return
		}
		var entries []x509.RevocationListEntry
		for _, sn := range s.revoked {
			entries = append(entries, x509.RevocationListEntry{SerialNumber: sn, RevocationTime: testNow.Add(-time.Minute)})
		}
		next := testNow.Add(time.Hour)
		if s.crlStale {
			next = testNow.Add(-time.Minute)
		}
		crl, _ := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: testNow.Add(-time.Hour), NextUpdate: next, RevokedCertificateEntries: entries}, s.p.ca, s.p.caKey)
		_, _ = w.Write(crl)
	default:
		http.NotFound(w, r)
	}
}

func TestRevocation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		ocsp, crl bool
		srv       server
		want      algo.Tri
		method    string
	}{
		{"revocation/OCSP good", true, false, server{ocspStatus: ocsp.Good}, algo.No, "OCSP"},
		{"revocation/OCSP revoked", true, false, server{ocspStatus: ocsp.Revoked}, algo.Yes, "OCSP"},
		{"revocation/OCSP unknown falls back to CRL", true, true, server{ocspStatus: ocsp.Unknown}, algo.No, "CRL"},
		{"revocation/OCSP down, CRL lists the serial", true, true, server{ocspStatus: -1, revoked: []*big.Int{big.NewInt(42)}}, algo.Yes, "CRL"},
		{"revocation/CRL not listed", false, true, server{revoked: []*big.Int{big.NewInt(7)}}, algo.No, "CRL"},
		{"revocation/CRL stale", false, true, server{crlStale: true}, algo.Unknown, ""},
		{"revocation/CRL too large", false, true, server{huge: true}, algo.Unknown, ""},
		{"revocation/no URLs", false, false, server{}, algo.Unknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := c.srv
			hs := httptest.NewServer(&srv)
			t.Cleanup(hs.Close)
			var ou, cu string
			if c.ocsp {
				ou = hs.URL + "/ocsp"
			}
			if c.crl {
				cu = hs.URL + "/crl"
			}
			p := newPKI(t, ou, cu)
			srv.p = p
			a := p.assess(t, hs.Client())
			require.Equal(t, "trusted", string(a.Trust))
			assert.True(t, a.Revocation.Checked)
			assert.Equal(t, c.want, a.Revocation.Revoked, a.Revocation.Detail)
			if c.method != "" {
				assert.Contains(t, a.Revocation.Method, c.method)
			}
			assert.Equal(t, c.want, a.Evidence().Revoked)
		})
	}
}

func TestRevocation_SkipsNonHTTP(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "ldap://ocsp.example/x", "file:///etc/passwd")
	a := p.assess(t, &http.Client{Transport: failTransport{t}})
	assert.Equal(t, algo.Unknown, a.Revocation.Revoked)
	assert.Contains(t, a.Revocation.Detail, "skipped non-HTTP URL")
}

func TestRevocation_NoIssuer(t *testing.T) {
	t.Parallel()
	b, err := certs.ParseBytes("leaf", fixture(t, "mldsa87-leaf-only.pem"), cliOpts)
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: testTrust(t), Now: fixedClock,
		Revocation: checker(t, certs.RevocationConfig{Client: &http.Client{Transport: failTransport{t}}})})
	require.NoError(t, err)
	assert.Contains(t, a.Revocation.Detail, "issuer certificate not available")
}

// failTransport fails the test if any request is made.
type failTransport struct{ t *testing.T }

func (f failTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("unexpected request to %s", r.URL)
	return nil, io.EOF
}
