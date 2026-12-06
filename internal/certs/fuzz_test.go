package certs_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// Fuzz targets for every parser of untrusted input (spec/TESTING.md §5). A target passes if the
// code never panics or hangs and never accepts a private key.

func seedFixtures(f *testing.F) {
	f.Helper()
	entries, err := os.ReadDir(filepath.Join("testdata", "certs"))
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join("testdata", "certs", e.Name())) // #nosec G304 -- test fixtures
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
		if blk, _ := pem.Decode(b); blk != nil {
			f.Add(blk.Bytes)
		}
	}
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
}

// FuzzParseBytes covers PEM, DER and PKCS#7 input handling and private-key rejection.
func FuzzParseBytes(f *testing.F) {
	seedFixtures(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		hasKey := certs.ContainsPrivateKey(data)
		b, err := certs.ParseBytes("fuzz", data, certs.ParseOptions{MaxBytes: certs.PortalMaxBytes, MaxCerts: certs.PortalMaxCerts, RejectPrivateKeys: true})
		if hasKey && err == nil {
			t.Fatalf("accepted input that contains a private key")
		}
		if bytes.Contains(data, []byte("PRIVATE KEY-----")) && err == nil {
			t.Fatalf("accepted a PEM private key")
		}
		if err == nil && len(b.DER) == 0 {
			t.Fatalf("no error but no certificates")
		}
	})
}

// FuzzParse covers the raw and crypto/x509 certificate parser, then chain assessment.
func FuzzParse(f *testing.F) {
	seedFixtures(f)
	r := testRulesF(f)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := certs.Parse(der, r)
		if err != nil {
			return
		}
		if c.Key.Family == "" || c.Signature.Family == "" {
			t.Fatalf("parsed certificate without key or signature family")
		}
		a, err := certs.Assess(context.Background(), &certs.Bundle{Name: "fuzz", DER: [][]byte{der}}, certs.Options{Rules: r, Trust: ts, Now: fixedClock})
		if err != nil {
			return
		}
		_ = a.Evidence()
	})
}

// FuzzParsePKCS7 covers the PKCS#7 certificate extractor.
func FuzzParsePKCS7(f *testing.F) {
	seedFixtures(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := certs.ParsePKCS7(data)
		if err == nil && len(out) > certs.CLIMaxCerts {
			t.Fatalf("returned %d certificates, above the limit", len(out))
		}
	})
}

// FuzzContainsPrivateKey checks the detector is stable when a key block is appended to any input.
func FuzzContainsPrivateKey(f *testing.F) {
	seedFixtures(f)
	key := []byte("\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = certs.ContainsPrivateKey(data)
		if !certs.ContainsPrivateKey(append(append([]byte{}, data...), key...)) {
			t.Fatalf("missed a PEM private key appended to the input")
		}
	})
}
