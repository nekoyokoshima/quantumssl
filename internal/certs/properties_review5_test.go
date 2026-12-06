package certs

// Phase 3c security review (review 5): properties of the private-key detector checked that hold.

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// Every testkeys format, and keys glued to or after DER certificates and PKCS#7, are refused.
func TestReview5Props_KeysFound(t *testing.T) {
	t.Parallel()
	ks := testkeys.New(t)
	p8, err := x509.MarshalPKCS8PrivateKey(ks.EC)
	if err != nil {
		t.Fatal(err)
	}
	samples := ks.Keys(t)
	for name, data := range map[string][]byte{
		"DER certificate then DER PKCS#8":            review5Join(ks.CertDER, p8),
		"DER .p7b then DER PKCS#8":                   review5Join(review5PKCS7(ks.CertDER), p8),
		"DER certificate glued to a neutral PEM key": review5Join(ks.CertDER, pem.EncodeToMemory(&pem.Block{Type: "DATA", Bytes: p8})),
		"PEM certificate then bare base64 PKCS#8":    review5Join(ks.CertPEM, []byte(base64.StdEncoding.EncodeToString(p8)+"\n")),
	} {
		samples = append(samples, testkeys.Sample{Name: name, Data: data})
	}
	for _, s := range samples {
		if !ContainsPrivateKey(s.Data) {
			t.Errorf("%s: not found", s.Name)
		}
	}
}

// No certificate fixture is refused as a key (the reason for D-118).
func TestReview5Props_FixturesNotKeys(t *testing.T) {
	t.Parallel()
	names, err := filepath.Glob(filepath.Join("testdata", "certs", "*"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, n := range names {
		b, err := os.ReadFile(n) // #nosec G304 -- test fixtures
		if err != nil {
			t.Fatal(err)
		}
		if ContainsPrivateKey(b) {
			t.Errorf("%s: certificate fixture refused as a key", n)
		}
	}
}
