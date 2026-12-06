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
	"time"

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

// R5-H1: ContainsPrivateKey calls pem.Decode once for every "-----BEGIN " in the input, and each
// call reads to the end of the input, so a 1 MiB upload of PEM markers costs tens of seconds of
// CPU (36 s measured on an M-series Mac). The portal runs it on every upload part before the
// CSRF check and again in ParseBytes.
func TestReview5_ContainsPrivateKeyQuadraticOnPEMMarkers(t *testing.T) {
	unit := "\n-----BEGIN X-----\n-----END Y-----\n"
	data := bytes.Repeat([]byte(unit), PortalMaxBytes/len(unit))
	done := make(chan bool, 1)
	start := time.Now()
	go func() { done <- ContainsPrivateKey(data) }()
	select {
	case got := <-done:
		if got {
			t.Errorf("PEM markers without a key were reported as a key")
		}
		if d := time.Since(start); d > raceSlowdown*2*time.Second {
			t.Errorf("ContainsPrivateKey took %v on %d bytes", d, len(data))
		}
	case <-time.After(raceSlowdown * 2 * time.Second):
		t.Fatalf("ContainsPrivateKey on %d bytes of PEM markers did not finish within %d s (linear work is a few ms)", len(data), raceSlowdown*2)
	}
}

// review5DERLength is a DER length (minimal form).
func review5DERLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

// review5ArcsOK reports whether b reads as OBJECT IDENTIFIER arcs (no leading 0x80, at most four
// bytes an arc) and ends on an arc's last byte.
func review5ArcsOK(b []byte) bool {
	start, n := true, 0
	for _, c := range b {
		if start && c == 0x80 {
			return false
		}
		if n++; n > 4 {
			return false
		}
		start = c&0x80 == 0
		if start {
			n = 0
		}
	}
	return start
}

// review5NestedOIDs builds about size bytes of DER in which every level is
// SEQUENCE { INTEGER 0, SEQUENCE { OBJECT IDENTIFIER <the next level> } }: the shape of a PKCS#8
// PrivateKeyInfo up to its algorithm, with no key. The bytes of each level are valid OID arcs, so
// the OID of level k is the whole of levels k+1..n. derKeyInside tries every 0x30 and isPKCS8
// parses each level's OID in full (allocating 8 bytes per OID byte), so the work is quadratic.
func review5NestedOIDs(size int) []byte {
	header := func(content int) []byte {
		oid := append([]byte{0x06}, review5DERLength(content)...)
		alg := append(append([]byte{0x30}, review5DERLength(len(oid)+content)...), oid...)
		inner := append([]byte{0x02, 0x01, 0x00}, alg...)
		return append(append([]byte{0x30}, review5DERLength(len(inner)+content)...), inner...)
	}
	var heads [][]byte
	total, pads := 1, 0 // the innermost OID content is one 0x01 arc; padding arcs are 0x01 too
	for {
		var h []byte
		pad := 0
		for ; pad < 1024; pad++ {
			if h = header(total + pad); review5ArcsOK(append(append([]byte{}, h...), 0x30)) {
				break
			}
		}
		if pad == 1024 || total+pad+len(h) > size {
			break
		}
		heads = append(heads, h)
		total += pad + len(h)
		pads += pad
	}
	out := make([]byte, 0, total)
	for i := len(heads) - 1; i >= 0; i-- {
		out = append(out, heads[i]...)
	}
	out = append(out, 0x01)
	return append(out, bytes.Repeat([]byte{0x01}, pads)...)
}

// R5-H2: derKeyInside runs the strict parsers of keys.go at every 0x30 of the bytes outside PEM
// blocks, and isPKCS8 (like isEncryptedPKCS8 and isPKCS12) reads a whole OBJECT IDENTIFIER, which
// cryptobyte decodes into a slice of len+1 ints. Nested PKCS#8-shaped headers make every level's
// OID the rest of the input: 64 KiB costs 0.4 s, 256 KiB 5.9 s, 1 MiB 87 s (measured). No
// PEM marker is needed, so a plain .der upload does it.
func TestReview5_ContainsPrivateKeyQuadraticOnNestedOIDs(t *testing.T) {
	data := review5NestedOIDs(PortalMaxBytes)
	if len(data) < PortalMaxBytes-4096 {
		t.Fatalf("built only %d bytes", len(data))
	}
	done := make(chan bool, 1)
	start := time.Now()
	go func() { done <- ContainsPrivateKey(data) }()
	select {
	case got := <-done:
		if got {
			t.Errorf("nested headers without a key were reported as a key")
		}
		if d := time.Since(start); d > raceSlowdown*2*time.Second {
			t.Errorf("ContainsPrivateKey took %v on %d bytes", d, len(data))
		}
	case <-time.After(raceSlowdown * 2 * time.Second):
		t.Fatalf("ContainsPrivateKey on %d bytes of nested DER did not finish within %d s", len(data), raceSlowdown*2)
	}
}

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
