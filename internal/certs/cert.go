package certs

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Cert is one parsed certificate. Algorithms are always read from the raw ASN.1, so they are
// known even when crypto/x509 cannot parse the certificate (SPEC §3, §8.2).
type Cert struct {
	DER  []byte            `json:"-"`
	X509 *x509.Certificate `json:"-"`
	// ParseNote explains why crypto/x509 could not parse the certificate, if it could not.
	ParseNote string `json:"parse_note,omitempty"`

	Subject    string         `json:"subject"`
	Issuer     string         `json:"issuer"`
	Serial     string         `json:"serial"`
	SANs       []string       `json:"sans,omitempty"`
	NotBefore  time.Time      `json:"not_before"`
	NotAfter   time.Time      `json:"not_after"`
	IsCA       bool           `json:"is_ca"`
	PathLen    *int           `json:"path_len,omitempty"`
	Key        algo.Key       `json:"key"`
	Signature  algo.Signature `json:"signature"`
	SHA256     string         `json:"sha256"`
	OCSP       []string       `json:"ocsp,omitempty"`
	CRLDP      []string       `json:"crl_distribution_points,omitempty"`
	SelfIssued bool           `json:"self_issued"`
	rawSubject []byte
	rawIssuer  []byte
	tbs        []byte
	sigValue   []byte
	spkiKey    []byte
}

// raw is the subset of a certificate read with cryptobyte.
type raw struct {
	tbs, sigValue, rawIssuer, rawSubject []byte
	sigOID, sigParams                    []byte
	keyOID, keyParams, keyBits           []byte
	notBefore, notAfter                  time.Time
}

var errMalformed = errors.New("malformed certificate")

func readAlgID(s *cryptobyte.String) (oid, params []byte, ok bool) {
	var alg cryptobyte.String
	var o cryptobyte.String
	if !s.ReadASN1(&alg, cbasn1.SEQUENCE) || !alg.ReadASN1(&o, cbasn1.OBJECT_IDENTIFIER) {
		return nil, nil, false
	}
	return o, alg, true
}

func readTime(s *cryptobyte.String) (time.Time, bool) {
	var t time.Time
	switch {
	case s.PeekASN1Tag(cbasn1.UTCTime):
		return t, s.ReadASN1UTCTime(&t)
	case s.PeekASN1Tag(cbasn1.GeneralizedTime):
		return t, s.ReadASN1GeneralizedTime(&t)
	}
	return t, false
}

func parseRaw(der []byte) (*raw, error) {
	r := &raw{}
	s := cryptobyte.String(der)
	var cert, tbsEl, tbs, sig cryptobyte.String
	if !s.ReadASN1(&cert, cbasn1.SEQUENCE) || !s.Empty() ||
		!cert.ReadASN1Element(&tbsEl, cbasn1.SEQUENCE) {
		return nil, errMalformed
	}
	r.tbs = tbsEl
	tbs = tbsEl
	if !tbs.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		return nil, errMalformed
	}
	if tbs.PeekASN1Tag(cbasn1.Tag(0).ContextSpecific().Constructed()) {
		if !tbs.SkipASN1(cbasn1.Tag(0).ContextSpecific().Constructed()) {
			return nil, errMalformed
		}
	}
	var issuer, validity, subject, spki cryptobyte.String
	var ok bool
	if !tbs.SkipASN1(cbasn1.INTEGER) { // serial
		return nil, errMalformed
	}
	if _, _, ok = readAlgID(&tbs); !ok {
		return nil, errMalformed
	}
	if !tbs.ReadASN1Element(&issuer, cbasn1.SEQUENCE) || !tbs.ReadASN1(&validity, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&subject, cbasn1.SEQUENCE) || !tbs.ReadASN1(&spki, cbasn1.SEQUENCE) {
		return nil, errMalformed
	}
	r.rawIssuer, r.rawSubject = issuer, subject
	if r.notBefore, ok = readTime(&validity); !ok {
		return nil, errMalformed
	}
	if r.notAfter, ok = readTime(&validity); !ok {
		return nil, errMalformed
	}
	if r.keyOID, r.keyParams, ok = readAlgID(&spki); !ok {
		return nil, errMalformed
	}
	var bits asn1.BitString
	var bs cryptobyte.String
	if !spki.ReadASN1Element(&bs, cbasn1.BIT_STRING) {
		return nil, errMalformed
	}
	if _, err := asn1.Unmarshal(bs, &bits); err != nil {
		return nil, errMalformed
	}
	r.keyBits = bits.Bytes
	if r.sigOID, r.sigParams, ok = readAlgID(&cert); !ok {
		return nil, errMalformed
	}
	if !cert.ReadASN1Element(&sig, cbasn1.BIT_STRING) {
		return nil, errMalformed
	}
	var sigBits asn1.BitString
	if _, err := asn1.Unmarshal(sig, &sigBits); err != nil {
		return nil, errMalformed
	}
	r.sigValue = sigBits.Bytes
	return r, nil
}

func oidString(der []byte) string {
	var oid asn1.ObjectIdentifier
	full := cryptobyte.NewBuilder(nil)
	full.AddASN1(cbasn1.OBJECT_IDENTIFIER, func(b *cryptobyte.Builder) { b.AddBytes(der) })
	enc, err := full.Bytes()
	if err != nil {
		return ""
	}
	if _, err := asn1.Unmarshal(enc, &oid); err != nil {
		return ""
	}
	return oid.String()
}

func nameString(rawName []byte) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(rawName, &seq); err != nil {
		return "(unparseable name)"
	}
	var n pkix.Name
	n.FillFromRDNSequence(&seq)
	return Display(n.String())
}

// Parse parses one DER certificate.
func Parse(der []byte, r *rules.Rules) (*Cert, error) {
	rw, err := parseRaw(der)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	c := &Cert{
		DER: der, SHA256: hex.EncodeToString(sum[:]),
		NotBefore: rw.notBefore, NotAfter: rw.notAfter,
		rawSubject: rw.rawSubject, rawIssuer: rw.rawIssuer,
		tbs: rw.tbs, sigValue: rw.sigValue, spkiKey: rw.keyBits,
		SelfIssued: bytes.Equal(rw.rawSubject, rw.rawIssuer),
		Subject:    nameString(rw.rawSubject), Issuer: nameString(rw.rawIssuer),
	}
	c.Key = identifyKey(rw, r)
	c.Signature = identifySignature(rw, r)

	x, xerr := x509.ParseCertificate(der)
	if xerr != nil {
		c.ParseNote = Display(xerr.Error())
		return c, nil
	}
	c.X509 = x
	c.Subject, c.Issuer = Display(x.Subject.String()), Display(x.Issuer.String())
	c.Serial = x.SerialNumber.Text(16)
	for _, n := range x.DNSNames {
		c.SANs = append(c.SANs, Display(n))
	}
	for _, ip := range x.IPAddresses {
		c.SANs = append(c.SANs, ip.String())
	}
	c.IsCA = x.BasicConstraintsValid && x.IsCA
	if x.BasicConstraintsValid && (x.MaxPathLen > 0 || x.MaxPathLenZero) {
		pl := x.MaxPathLen
		c.PathLen = &pl
	}
	for _, u := range x.OCSPServer {
		c.OCSP = append(c.OCSP, Display(u))
	}
	for _, u := range x.CRLDistributionPoints {
		c.CRLDP = append(c.CRLDP, Display(u))
	}
	return c, nil
}

func identifyKey(rw *raw, r *rules.Rules) algo.Key {
	oid := oidString(rw.keyOID)
	k := algo.Key{Family: algo.FamilyUnknown, OID: oid}
	e, ok := r.IdentifyKeyOID(oid)
	if !ok {
		return k
	}
	k.Family, k.Param = e.Family, e.Param
	switch e.Family {
	case algo.FamilyRSA:
		if n := rsaModulus(rw.keyBits); n != nil {
			k.Bits = n.BitLen()
			if IsROCA(n) {
				k.Weak, k.WeakReason = true, "ROCA (CVE-2017-15361) fingerprint"
			}
		}
	case algo.FamilyECDSA:
		k.Curve = "unknown"
		params := cryptobyte.String(rw.keyParams)
		var curve cryptobyte.String
		if params.ReadASN1(&curve, cbasn1.OBJECT_IDENTIFIER) {
			if ce, ok := r.IdentifyCurveOID(oidString(curve)); ok {
				k.Curve, k.Bits = ce.Curve, ce.Bits
			}
		}
	case algo.FamilyDSA:
		params := cryptobyte.String(rw.keyParams)
		var seq cryptobyte.String
		p := new(big.Int)
		if params.ReadASN1(&seq, cbasn1.SEQUENCE) && seq.ReadASN1Integer(p) {
			k.Bits = p.BitLen()
		}
	case algo.FamilyLMSHSS:
		// RFC 9708: the key is u32str(L) || LMS public key. L = 1 is plain LMS.
		if len(rw.keyBits) >= 4 {
			if binary.BigEndian.Uint32(rw.keyBits[:4]) == 1 {
				k.Param = "LMS"
			} else {
				k.Param = "HSS"
			}
		}
	}
	return k
}

func rsaModulus(key []byte) *big.Int {
	s := cryptobyte.String(key)
	var seq cryptobyte.String
	n := new(big.Int)
	if !s.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1Integer(n) || n.Sign() <= 0 {
		return nil
	}
	return n
}

func identifySignature(rw *raw, r *rules.Rules) algo.Signature {
	oid := oidString(rw.sigOID)
	s, _ := r.IdentifySignatureOID(oid)
	if s.Hash == "from_params" {
		s.Hash = pssHash(rw.sigParams, r)
		s.Name = "RSASSA-PSS with " + s.Hash
	}
	return s
}

// pssHash reads the hash from RSASSA-PSS-params; the default is SHA-1 (RFC 4055).
func pssHash(algID []byte, r *rules.Rules) string {
	s := cryptobyte.String(algID) // the AlgorithmIdentifier's parameters (after the OID)
	var params, hashAlg cryptobyte.String
	if !s.ReadASN1(&params, cbasn1.SEQUENCE) {
		return "SHA-1"
	}
	if !params.PeekASN1Tag(cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return "SHA-1"
	}
	var hashOID cryptobyte.String
	if !params.ReadASN1(&hashAlg, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return "unknown"
	}
	var alg cryptobyte.String
	if !hashAlg.ReadASN1(&alg, cbasn1.SEQUENCE) || !alg.ReadASN1(&hashOID, cbasn1.OBJECT_IDENTIFIER) {
		return "unknown"
	}
	if h, ok := r.IdentifyHashOID(oidString(hashOID)); ok {
		return h
	}
	return "unknown"
}
