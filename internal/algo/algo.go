// Package algo holds plain descriptions of cryptographic algorithms found by the scanners.
// It has no behaviour beyond small helpers: classification lives in internal/rules and
// grading in internal/rating.
package algo

import (
	"strconv"
	"strings"
)

// Family names a public-key algorithm family. Values match the "family" fields in rules.yaml.
type Family string

const (
	FamilyRSA        Family = "RSA"
	FamilyECDSA      Family = "ECDSA"
	FamilyEd25519    Family = "Ed25519"
	FamilyEd448      Family = "Ed448"
	FamilyDSA        Family = "DSA"
	FamilyMLDSA      Family = "ML-DSA"
	FamilyHashMLDSA  Family = "HashML-DSA"
	FamilySLHDSA     Family = "SLH-DSA"
	FamilyHashSLHDSA Family = "HashSLH-DSA"
	FamilyComposite  Family = "Composite-ML-DSA"
	FamilyLMSHSS     Family = "LMS-HSS"
	FamilyXMSS       Family = "XMSS"
	FamilyXMSSMT     Family = "XMSSMT"
	FamilyMLKEM      Family = "ML-KEM"
	FamilyUnknown    Family = "unknown"
)

// Key describes a public key.
type Key struct {
	Family Family `json:"family"`
	// Param is the parameter set for PQC keys, e.g. "ML-DSA-87" or "SLH-DSA-SHA2-128s".
	Param string `json:"param,omitempty"`
	// Bits is the modulus size for RSA and DSA, and the field size for EC keys.
	Bits int `json:"bits,omitempty"`
	// Curve is the curve name for EC keys: "P-256", "P-384", "P-521", "P-224", "P-192",
	// "brainpoolP256r1", "secp256k1", or "unknown".
	Curve string `json:"curve,omitempty"`
	// OID is the SubjectPublicKeyInfo algorithm OID in dotted form.
	OID string `json:"oid,omitempty"`
	// Weak is set when the key is known to be weak (for example the ROCA fingerprint).
	Weak       bool   `json:"weak,omitempty"`
	WeakReason string `json:"weak_reason,omitempty"`
}

// String returns a short human description such as "RSA 2048" or "ECDSA P-384".
func (k Key) String() string {
	switch {
	case k.Param != "":
		return k.Param
	case k.Family == FamilyRSA || k.Family == FamilyDSA:
		return string(k.Family) + " " + strconv.Itoa(k.Bits)
	case k.Family == FamilyECDSA:
		return "ECDSA " + k.Curve
	case k.Family == "":
		return string(FamilyUnknown)
	}
	return string(k.Family)
}

// Signature describes a certificate signature algorithm.
type Signature struct {
	Name   string `json:"name"`
	Family Family `json:"family"`
	// Hash is the digest for classical signatures ("SHA-256", "SHA-384", "SHA-1", ...).
	Hash string `json:"hash,omitempty"`
	// Param is the parameter set for PQC signatures.
	Param string `json:"param,omitempty"`
	OID   string `json:"oid,omitempty"`
}

// Protocol identifiers. Values match rules.yaml and rating.yaml.
const (
	SSL2  = "ssl2"
	SSL3  = "ssl3"
	TLS10 = "tls1.0"
	TLS11 = "tls1.1"
	TLS12 = "tls1.2"
	TLS13 = "tls1.3"
)

// Key exchange kinds for TLS 1.2 and earlier key exchanges that are not a named group.
const (
	KexGroup            = "group"
	KexRSATransport     = "rsa_transport"
	KexDHE              = "dhe"
	KexDHEFixedSubgroup = "dhe_fixed_subgroup"
	KexAnonymous        = "anonymous"
	KexExport           = "export"
	KexNull             = "null"
	KexECDHEOtherCurve  = "ecdhe_other_curve"
	KexWeakKey          = "weak_key"
)

// KeyExchange is one accepted key exchange: a named group (TLS 1.3 or TLS 1.2 ECDHE/FFDHE),
// or a TLS 1.2 mechanism described by Kind and Bits.
type KeyExchange struct {
	// Group is the IANA group name, e.g. "MLKEM1024" or "secp384r1". Empty when Kind is not "group".
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind"`
	Bits  int    `json:"bits,omitempty"`
}

// String describes the key exchange.
func (k KeyExchange) String() string {
	if k.Group != "" {
		return k.Group
	}
	if k.Bits > 0 {
		return strings.ToUpper(k.Kind) + " " + strconv.Itoa(k.Bits)
	}
	return strings.ToUpper(k.Kind)
}

// Tri is a three-valued result for checks that may not be determinable.
type Tri string

const (
	Yes     Tri = "yes"
	No      Tri = "no"
	Unknown Tri = "unknown"
)
