package certs

// Phase 3c security review (review 5): tests that prove findings in the private-key detector.
// Each one failed before its t.Skip was added; remove the skip together with the fix.

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// review5PKCS7 is a degenerate PKCS#7 SignedData (a .p7b) whose certificate set holds the given
// elements as they are.
func review5PKCS7(elements ...[]byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
		b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(1)
				b.AddASN1(cbasn1.SET, func(*cryptobyte.Builder) {})
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
				})
				b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
					for _, e := range elements {
						b.AddBytes(e)
					}
				})
				b.AddASN1(cbasn1.SET, func(*cryptobyte.Builder) {})
			})
		})
	})
	return b.BytesOrPanic()
}

// review5Indefinite re-encodes the outer SEQUENCE of a DER blob with an indefinite length (BER),
// as some tools write PKCS#12 and PKCS#8 files. OpenSSL reads both (checked with OpenSSL 4.1:
// "openssl pkcs12 -info" and "openssl pkey -inform DER").
func review5Indefinite(der []byte) []byte {
	hl := 2
	if der[1]&0x80 != 0 {
		hl += int(der[1] & 0x7f)
	}
	out := append([]byte{0x30, 0x80}, der[hl:]...)
	return append(out, 0, 0)
}

func review5Join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// R5-M1: skipCertificates drops a DER PKCS#7 structure unread, and inside PEM blocks only the
// whole body is classified, so a private key carried in a .p7b's certificate set is no longer
// found (the detector before D-118 searched every offset of the DER and found it). ParseBytes
// accepts the file and the portal grades and stores the certificate (201) without telling the
// user that the file holds a key.
func TestReview5_KeyInsidePKCS7NotRefused(t *testing.T) {
	ks := testkeys.New(t)
	p8, err := x509.MarshalPKCS8PrivateKey(ks.EC)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := x509.MarshalPKCS1PrivateKey(ks.RSA)
	for name, data := range map[string][]byte{
		"DER .p7b: certificate and PKCS#8": review5PKCS7(ks.CertDER, p8),
		"DER .p7b: certificate and PKCS#1": review5PKCS7(ks.CertDER, pkcs1),
		"PEM PKCS7 block with a PKCS#8":    pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: review5PKCS7(ks.CertDER, p8)}),
	} {
		if !ContainsPrivateKey(data) {
			t.Errorf("%s: ContainsPrivateKey = false", name)
		}
		if _, err := ParseBytes("upload", data, ParseOptions{MaxBytes: PortalMaxBytes, MaxCerts: PortalMaxCerts, RejectPrivateKeys: true}); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("%s: ParseBytes err = %v, want ErrPrivateKey", name, err)
		}
	}
}

// R5-L1: decoded content is only checked as one whole, strict-DER blob. The every-offset search
// runs on raw bytes outside PEM blocks only, so key material inside a PEM body or a bare base64
// run is missed when anything else shares the blob (a certificate before it, one trailing byte),
// when it is BER rather than DER, or when the END line does not match the BEGIN line. With a
// certificate in the same file, ParseBytes accepts every one of these.
func TestReview5_KeyInsideDecodedBlobNotRefused(t *testing.T) {
	ks := testkeys.New(t)
	p8, err := x509.MarshalPKCS8PrivateKey(ks.EC)
	if err != nil {
		t.Fatal(err)
	}
	p12, err := pkcs12.Modern.Encode(ks.EC, ks.Cert, nil, "secret")
	if err != nil {
		t.Fatal(err)
	}
	block := func(typ string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}) }
	for name, data := range map[string][]byte{
		"PEM block: PKCS#8 and one trailing byte":   review5Join(ks.CertPEM, block("DATA", review5Join(p8, []byte{0}))),
		"CERTIFICATE block: certificate and PKCS#8": block("CERTIFICATE", review5Join(ks.CertDER, p8)),
		"bare base64 of certificate and PKCS#8":     review5Join(ks.CertPEM, []byte(base64.StdEncoding.EncodeToString(review5Join(ks.CertDER, p8))+"\n")),
		"PEM block: BER PKCS#8":                     review5Join(ks.CertPEM, block("DATA", review5Indefinite(p8))),
		"PEM block: BER PKCS#12":                    review5Join(ks.CertPEM, block("PKCS12", review5Indefinite(p12))),
		"END line does not match BEGIN":             review5Join(ks.CertPEM, []byte("-----BEGIN KEY-----\n"+base64.StdEncoding.EncodeToString(p8)+"\n-----END CERTIFICATE-----\n")),
	} {
		if !ContainsPrivateKey(data) {
			t.Errorf("%s: ContainsPrivateKey = false", name)
		}
		if _, err := ParseBytes("upload", data, ParseOptions{MaxBytes: PortalMaxBytes, MaxCerts: PortalMaxCerts, RejectPrivateKeys: true}); !errors.Is(err, ErrPrivateKey) {
			t.Errorf("%s: ParseBytes err = %v, want ErrPrivateKey", name, err)
		}
	}
	// Bare base64 of a BER PKCS#12 alone is refused, but as "no certificate", not as a key.
	if !ContainsPrivateKey([]byte(base64.StdEncoding.EncodeToString(review5Indefinite(p12)))) {
		t.Errorf("bare base64 BER PKCS#12: ContainsPrivateKey = false")
	}
}
