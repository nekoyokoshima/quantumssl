package certs

// Phase 3c security review (review 5): properties of the private-key detector checked that hold.

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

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

// Inputs without PEM markers or nested OIDs stay fast at the portal's 1 MiB limit.
func TestReview5Props_LinearInputs(t *testing.T) {
	t.Parallel()
	random := make([]byte, PortalMaxBytes)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	seqs := make([]byte, 0, PortalMaxBytes)
	for len(seqs) < PortalMaxBytes-5 {
		seqs = append(seqs, 0x30, 0x03, 0x02, 0x01, 0x00)
	}
	b64 := make([]byte, 0, PortalMaxBytes)
	for len(b64) < PortalMaxBytes-5 {
		b64 = append(b64, "QUFB\n"...)
	}
	for name, data := range map[string][]byte{"random": random, "tiny sequences": seqs, "one base64 run": b64} {
		start := time.Now()
		ContainsPrivateKey(data)
		if d := time.Since(start); d > raceSlowdown*time.Second {
			t.Errorf("%s: %v", name, d)
		}
	}
}
