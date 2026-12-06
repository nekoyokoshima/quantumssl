package certs

import (
	"encoding/asn1"
	"sync"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Private-key recognition (D-118, owner's decision of 6 December 2026). A DER blob counts as a
// private key only when one of these strict parsers accepts the whole blob, with nothing left
// over: PKCS#1 RSAPrivateKey (RFC 8017 A.1.2), SEC1 ECPrivateKey (RFC 5915 §3), PKCS#8
// PrivateKeyInfo / OneAsymmetricKey (RFC 5958 §2) with a known key algorithm (the
// key_algorithm_oids of rules.yaml, which include ML-DSA, SLH-DSA and ML-KEM, plus the
// key-agreement OIDs below), EncryptedPrivateKeyInfo (RFC 5958 §3) with a known PBES2 or PBES1
// algorithm, or a PKCS#12 PFX (RFC 7292 §4). They parse the ASN.1 structure, not the key values,
// so keys on curves and algorithms Go cannot load (brainpool, Ed448, SLH-DSA) are still refused,
// and each candidate costs a fixed number of header reads however long it is.
//
// The loose shape used before (any SEQUENCE { INTEGER 0 or 1, ... }) matched bytes inside
// ordinary certificates, for example the ASCII digits of a validity time, and refused them.

// keyAgreementOIDs are PKCS#8 algorithms for keys that are not in a certificate's
// SubjectPublicKeyInfo table: X25519 and X448 (RFC 8410 §3), and Diffie-Hellman (RFC 3279
// §2.3.3).
var keyAgreementOIDs = map[string]bool{"1.3.101.110": true, "1.3.101.111": true, "1.2.840.10046.2.1": true}

// encryptionOIDs are the EncryptedPrivateKeyInfo algorithms: PBES2 (RFC 8018 A.4), PBES1
// (RFC 8018 A.3: MD2, MD5 or SHA-1 with DES or RC2) and the PKCS#12 PBE schemes (RFC 7292
// Appendix C).
var encryptionOIDs = map[string]bool{
	"1.2.840.113549.1.5.13": true,
	"1.2.840.113549.1.5.1":  true, "1.2.840.113549.1.5.3": true, "1.2.840.113549.1.5.4": true,
	"1.2.840.113549.1.5.6": true, "1.2.840.113549.1.5.10": true, "1.2.840.113549.1.5.11": true,
	"1.2.840.113549.1.12.1.1": true, "1.2.840.113549.1.12.1.2": true, "1.2.840.113549.1.12.1.3": true,
	"1.2.840.113549.1.12.1.4": true, "1.2.840.113549.1.12.1.5": true, "1.2.840.113549.1.12.1.6": true,
}

var (
	oidPKCS7Data   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7Signed = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	ctx0           = cbasn1.Tag(0).ContextSpecific()
	ctx1           = cbasn1.Tag(1).ContextSpecific()
)

// maxOIDElement bounds an OBJECT IDENTIFIER the key parsers decode: every OID they know is far
// shorter. A longer one is not a key, and decoding it would cost time in proportion to its length
// at every offset of the input (review 5, R5-H2).
const maxOIDElement = 48

// readOID reads an OBJECT IDENTIFIER of at most maxOIDElement bytes.
func readOID(s *cryptobyte.String) (asn1.ObjectIdentifier, bool) {
	var el cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !s.ReadASN1Element(&el, cbasn1.OBJECT_IDENTIFIER) || len(el) > maxOIDElement || !el.ReadASN1ObjectIdentifier(&oid) {
		return nil, false
	}
	return oid, true
}

// readAlgorithm reads an AlgorithmIdentifier { OID, parameters OPTIONAL } with nothing after it.
func readAlgorithm(s *cryptobyte.String) (asn1.ObjectIdentifier, bool) {
	var alg, params cryptobyte.String
	var tag cbasn1.Tag
	if !s.ReadASN1(&alg, cbasn1.SEQUENCE) {
		return nil, false
	}
	oid, ok := readOID(&alg)
	if !ok {
		return nil, false
	}
	if !alg.Empty() && !alg.ReadAnyASN1Element(&params, &tag) {
		return nil, false
	}
	return oid, alg.Empty()
}

// keyRules is the rules table the PKCS#8 check reads its algorithm OIDs from.
var keyRules = sync.OnceValue(func() *rules.Rules {
	r, err := rules.Load()
	if err != nil {
		return nil // the embedded rules are tested; without them every OID counts (below)
	}
	return r
})

// isPrivateKeyDER reports whether der, as a whole, is a private key in one of the forms above.
func isPrivateKeyDER(der []byte) bool {
	return isPKCS1(der) || isSEC1(der) || isPKCS8(der) || isEncryptedPKCS8(der)
}

// readSeq reads der as exactly one SEQUENCE and returns its contents.
func readSeq(der []byte) (cryptobyte.String, bool) {
	s := cryptobyte.String(der)
	var seq cryptobyte.String
	if !s.ReadASN1(&seq, cbasn1.SEQUENCE) || !s.Empty() {
		return nil, false
	}
	return seq, true
}

// isPKCS1: RSAPrivateKey { version, n, e, d, p, q, dp, dq, qinv [, otherPrimeInfos] }.
func isPKCS1(der []byte) bool {
	seq, ok := readSeq(der)
	var v int64
	if !ok || !seq.ReadASN1Integer(&v) || (v != 0 && v != 1) {
		return false
	}
	for i := 0; i < 8; i++ {
		var n cryptobyte.String
		if !seq.ReadASN1(&n, cbasn1.INTEGER) || len(n) == 0 {
			return false
		}
		if i == 0 && len(n) < 32 { // the modulus: at least 256 bits
			return false
		}
	}
	if v == 1 && !seq.SkipASN1(cbasn1.SEQUENCE) {
		return false
	}
	return seq.Empty()
}

// isSEC1: ECPrivateKey { version 1, privateKey OCTET STRING, [0] parameters OPTIONAL,
// [1] publicKey OPTIONAL }.
func isSEC1(der []byte) bool {
	seq, ok := readSeq(der)
	var v int64
	var key cryptobyte.String
	if !ok || !seq.ReadASN1Integer(&v) || v != 1 || !seq.ReadASN1(&key, cbasn1.OCTET_STRING) || len(key) == 0 || len(key) > 72 {
		return false
	}
	if seq.PeekASN1Tag(ctx0.Constructed()) && !seq.SkipASN1(ctx0.Constructed()) {
		return false
	}
	if seq.PeekASN1Tag(ctx1.Constructed()) && !seq.SkipASN1(ctx1.Constructed()) {
		return false
	}
	return seq.Empty()
}

// isPKCS8: OneAsymmetricKey { version 0 or 1, AlgorithmIdentifier, privateKey OCTET STRING,
// [0] attributes OPTIONAL, [1] publicKey OPTIONAL }, with a known key algorithm.
func isPKCS8(der []byte) bool {
	seq, ok := readSeq(der)
	var v int64
	if !ok || !seq.ReadASN1Integer(&v) || (v != 0 && v != 1) {
		return false
	}
	oid, ok := readAlgorithm(&seq)
	if !ok || !seq.SkipASN1(cbasn1.OCTET_STRING) {
		return false
	}
	if seq.PeekASN1Tag(ctx0.Constructed()) && !seq.SkipASN1(ctx0.Constructed()) {
		return false
	}
	if seq.PeekASN1Tag(ctx1) && !seq.SkipASN1(ctx1) {
		return false
	}
	if !seq.Empty() {
		return false
	}
	name := oid.String()
	if keyAgreementOIDs[name] {
		return true
	}
	r := keyRules()
	if r == nil {
		return true
	}
	_, known := r.IdentifyKeyOID(name)
	return known
}

// isEncryptedPKCS8: EncryptedPrivateKeyInfo { AlgorithmIdentifier, encryptedData OCTET STRING }
// with a PBES2 or PBES1 algorithm.
func isEncryptedPKCS8(der []byte) bool {
	seq, ok := readSeq(der)
	if !ok {
		return false
	}
	oid, ok := readAlgorithm(&seq)
	return ok && seq.SkipASN1(cbasn1.OCTET_STRING) && seq.Empty() && encryptionOIDs[oid.String()]
}

// isPKCS12: PFX { version 3, authSafe ContentInfo (data or signedData), macData OPTIONAL }.
func isPKCS12(der []byte) bool {
	seq, ok := readSeq(der)
	var v int64
	var ci cryptobyte.String
	if !ok || !seq.ReadASN1Integer(&v) || v != 3 || !seq.ReadASN1(&ci, cbasn1.SEQUENCE) {
		return false
	}
	oid, ok := readOID(&ci)
	if !ok || !(oid.Equal(oidPKCS7Data) || oid.Equal(oidPKCS7Signed)) ||
		!ci.SkipASN1(ctx0.Constructed()) || !ci.Empty() {
		return false
	}
	if seq.PeekASN1Tag(cbasn1.SEQUENCE) && !seq.SkipASN1(cbasn1.SEQUENCE) {
		return false
	}
	return seq.Empty()
}
