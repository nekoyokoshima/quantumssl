// Package certs parses certificates, builds and validates chains, and turns the result into
// rating evidence (advisory §1, §3, §4; rating guide §2 and §5).
//
// Everything here treats input as untrusted: sizes and counts are limited, parsers never panic
// (fuzz tested), and private keys are detected so that callers can reject them. Private key
// material is never kept, printed or logged.
package certs

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"software.sslmate.com/src/go-pkcs12"
)

// Limits for untrusted input. The portal uses the SPEC §9.3 values; the CLI is more generous.
const (
	PortalMaxBytes = 1 << 20 // 1 MiB
	PortalMaxCerts = 10
	CLIMaxBytes    = 16 << 20
	CLIMaxCerts    = 100
)

// ErrPrivateKey is returned when private key material is found and the caller rejects it.
var ErrPrivateKey = errors.New("the file contains a private key: export only the certificate (never upload or share private keys)")

// ErrNoCertificates is returned when no certificate could be found.
var ErrNoCertificates = errors.New("no certificate found (expected PEM, DER, PKCS#7 or PKCS#12)")

// ErrInputTooLarge and ErrTooManyCertificates wrap the size and count refusals of ParseBytes.
var (
	ErrInputTooLarge       = errors.New("input too large")
	ErrTooManyCertificates = errors.New("too many certificates")
)

// ParseOptions controls input parsing.
type ParseOptions struct {
	MaxBytes int
	MaxCerts int
	// RejectPrivateKeys makes ParseBytes fail with ErrPrivateKey when a key is present (portal).
	// Otherwise the key is skipped and noted in Bundle.PrivateKeyFound (CLI).
	RejectPrivateKeys bool
	// PKCS12Password enables PKCS#12 input (CLI only). Nil means PKCS#12 is not accepted.
	PKCS12Password *string
}

// Bundle is the set of certificates read from one input.
type Bundle struct {
	Name            string
	DER             [][]byte
	PrivateKeyFound bool
	Notes           []string
}

// ParseBytes reads every certificate from one input (a file or an upload).
func ParseBytes(name string, data []byte, o ParseOptions) (*Bundle, error) {
	if o.MaxBytes > 0 && len(data) > o.MaxBytes {
		return nil, fmt.Errorf("%s: input is %d bytes, the limit is %d: %w", name, len(data), o.MaxBytes, ErrInputTooLarge)
	}
	b := &Bundle{Name: name}
	if ContainsPrivateKey(data) {
		if o.RejectPrivateKeys {
			return nil, ErrPrivateKey
		}
		b.PrivateKeyFound = true
		b.Notes = append(b.Notes, "A private key was found in the input and ignored. It was not stored or printed.")
	}

	if bytes.Contains(data, []byte("-----BEGIN")) {
		parsePEM(b, data)
	} else {
		if err := parseDER(b, data, o); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if o.MaxCerts > 0 && len(b.DER) > o.MaxCerts {
		return nil, fmt.Errorf("%s: %d certificates, the limit is %d: %w", name, len(b.DER), o.MaxCerts, ErrTooManyCertificates)
	}
	if len(b.DER) == 0 {
		return nil, fmt.Errorf("%s: %w", name, ErrNoCertificates)
	}
	return b, nil
}

func parsePEM(b *Bundle, data []byte) {
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return
		}
		switch {
		case blk.Type == "CERTIFICATE" || blk.Type == "X509 CERTIFICATE" || blk.Type == "TRUSTED CERTIFICATE":
			b.DER = append(b.DER, blk.Bytes)
		case blk.Type == "PKCS7" || blk.Type == "CMS" || blk.Type == "PKCS #7 SIGNED DATA":
			certs, err := ParsePKCS7(blk.Bytes)
			if err != nil {
				b.Notes = append(b.Notes, "Skipped a PKCS#7 block: "+err.Error())
				continue
			}
			b.DER = append(b.DER, certs...)
		case strings.Contains(blk.Type, "PRIVATE KEY"):
			// Already noted by ContainsPrivateKey; never kept.
		default:
			b.Notes = append(b.Notes, "Skipped a PEM block of type "+Display(blk.Type))
		}
	}
}

func parseDER(b *Bundle, data []byte, o ParseOptions) error {
	switch derKind(data) {
	case kindCertificate:
		b.DER = append(b.DER, data)
		return nil
	case kindPKCS7:
		certs, err := ParsePKCS7(data)
		if err != nil {
			return err
		}
		b.DER = append(b.DER, certs...)
		return nil
	case kindPKCS12:
		if o.PKCS12Password == nil {
			return errors.New("PKCS#12 files are not accepted here (they contain private keys)")
		}
		certs, err := decodePKCS12(data, *o.PKCS12Password)
		if err != nil {
			return err
		}
		b.DER = append(b.DER, certs...)
		return nil
	case kindPrivateKey:
		return nil // noted already; the bundle has no certificates
	}
	return ErrNoCertificates
}

// decodePKCS12 returns only the certificates; the private key is discarded at once.
func decodePKCS12(data []byte, password string) ([][]byte, error) {
	_, leaf, cas, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		cas, err = pkcs12.DecodeTrustStore(data, password)
		if err != nil {
			return nil, errors.New("cannot decode PKCS#12 (wrong password in QUANTUMSSL_P12_PASSWORD, or unsupported format)")
		}
	}
	var out [][]byte
	if leaf != nil {
		out = append(out, leaf.Raw)
	}
	for _, c := range cas {
		out = append(out, c.Raw)
	}
	return out, nil
}

type derType int

const (
	kindUnknown derType = iota
	kindCertificate
	kindPKCS7
	kindPKCS12
	kindPrivateKey
)

var oidSignedData = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02} // 1.2.840.113549.1.7.2

// isSignedData compares the lengths before the bytes: derKind runs at every offset of an upload,
// and bytes.Equal reads both slices in full under the race detector, which made nested
// OBJECT IDENTIFIERs quadratic in race builds (review 5, R5-H2).
func isSignedData(oid []byte) bool {
	return len(oid) == len(oidSignedData) && bytes.Equal(oid, oidSignedData)
}

// derKind classifies a DER blob by its outer structure without trusting its contents. A private
// key or PKCS#12 file is recognised only by the strict parsers of keys.go (D-118).
func derKind(data []byte) derType {
	switch {
	case isPrivateKeyDER(data):
		return kindPrivateKey
	case isPKCS12(data):
		return kindPKCS12
	}
	s := cryptobyte.String(data)
	var seq cryptobyte.String
	if !s.ReadASN1(&seq, cbasn1.SEQUENCE) || !s.Empty() {
		return kindUnknown
	}
	switch {
	case seq.PeekASN1Tag(cbasn1.SEQUENCE):
		// Certificate: SEQUENCE { tbs SEQUENCE, alg SEQUENCE, sig BIT STRING }
		var first, second cryptobyte.String
		if seq.ReadASN1(&first, cbasn1.SEQUENCE) && seq.ReadASN1(&second, cbasn1.SEQUENCE) && seq.PeekASN1Tag(cbasn1.BIT_STRING) {
			return kindCertificate
		}
	case seq.PeekASN1Tag(cbasn1.OBJECT_IDENTIFIER):
		var oid cryptobyte.String
		if seq.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) && isSignedData(oid) {
			return kindPKCS7
		}
	}
	return kindUnknown
}

// ContainsPrivateKey reports whether data holds private key material in any common encoding:
// a PEM "PRIVATE KEY" header of any kind (OpenSSH included), PKCS#8, encrypted PKCS#8, PKCS#1,
// SEC1 or PKCS#12 as DER, a PuTTY .ppk file, a JWK with private or secret members, and DER keys,
// PKCS#12 or OpenSSH key bodies as bare base64 without PEM armour (G15). DER is a key only when a
// strict parser accepts it in full (keys.go, D-118), and the bytes of certificates and PKCS#7
// structures are never searched, so an ordinary certificate is not refused.
func ContainsPrivateKey(data []byte) bool {
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) || bytes.Contains(data, []byte("PuTTY-User-Key-File-")) ||
		bytes.Contains(data, []byte("openssh-key-v1")) || jwkPrivate(data) {
		return true
	}
	if pemBlocksHaveKey(data) {
		return true
	}
	// Without PEM blocks the one chunk below is the whole input, and its scan covers blobHasKey:
	// the input is searched once, not twice.
	chunks := outsidePEM(data)
	whole := len(chunks) == 1 && len(chunks[0]) == len(data)
	if (!whole && blobHasKey(data)) || bareBase64Key(data) {
		return true
	}
	// Whole-server review L3 (D-101): a key outside the PEM blocks, as DER or bare base64, for
	// example after a PEM certificate. Text outside the blocks (subject=/issuer= lines in
	// OpenSSL output and CA bundles) is allowed; only key material there is refused.
	for _, chunk := range chunks {
		if keyOutsideCertificates(chunk) || base64RunHasKey(skipCertificates(chunk)) {
			return true
		}
	}
	return false
}

// outsidePEM returns the bytes outside "-----BEGIN ...-----" ... "-----END ...-----" blocks.
func outsidePEM(data []byte) [][]byte {
	var out [][]byte
	rest := data
	for {
		i := bytes.Index(rest, []byte("-----BEGIN "))
		if i < 0 {
			return append(out, rest)
		}
		out = append(out, rest[:i])
		j := bytes.Index(rest[i:], []byte("-----END "))
		if j < 0 {
			return out // an unterminated block: pem.Decode and the whole-input checks cover it
		}
		k := bytes.Index(rest[i+j+len("-----END "):], []byte("-----"))
		if k < 0 {
			return out
		}
		rest = rest[i+j+len("-----END ")+k+len("-----"):]
	}
}

// pemBlocksHaveKey decodes every PEM block, wherever it starts (a block glued to binary DER
// included), and reports a key in any of them. One forward pass (review 5, R5-H1): each
// "-----BEGIN " owns the bytes up to the next BEGIN or END marker, so every byte is decoded once.
// The body is decoded leniently (any END label, header lines skipped), so a block that pem.Decode
// would refuse is still searched (R5-L1).
func pemBlocksHaveKey(data []byte) bool {
	begin, end := []byte("-----BEGIN "), []byte("-----END ")
	nextEnd := -1
	for off := 0; ; {
		i := bytes.Index(data[off:], begin)
		if i < 0 {
			return false
		}
		start := off + i + len(begin)
		if nextEnd < start {
			nextEnd = len(data)
			if j := bytes.Index(data[start:], end); j >= 0 {
				nextEnd = start + j
			}
		}
		segEnd := nextEnd
		if j := bytes.Index(data[start:segEnd], begin); j >= 0 {
			segEnd = start + j
		}
		seg := data[start:segEnd]
		header, body, _ := bytes.Cut(seg, []byte("\n"))
		if bytes.Contains(header, []byte("PRIVATE KEY")) {
			return true
		}
		if der := lenientBase64(body); der != nil && blobHasKey(der) {
			return true
		}
		off = segEnd
	}
}

// lenientBase64 decodes a PEM body: whitespace and "Name: value" header lines are dropped; standard
// or URL alphabet, padded or not. nil if it is not base64.
func lenientBase64(body []byte) []byte {
	var b bytes.Buffer
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || bytes.IndexByte(line, ':') >= 0 {
			continue
		}
		b.Write(line)
	}
	if b.Len() < 16 {
		return nil
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if der, err := enc.DecodeString(b.String()); err == nil {
			return der
		}
	}
	return nil
}

// blobHasKey reports a key in decoded bytes (a PEM body, a bare base64 run, the input itself):
// the whole blob is a key or PKCS#12, an OpenSSH key body, or a key sits anywhere outside the
// certificates in it (R5-L1: a key after a certificate in one block, a key with a trailing byte).
func blobHasKey(der []byte) bool {
	if k := derKind(der); k == kindPrivateKey || k == kindPKCS12 {
		return true
	}
	return bytes.HasPrefix(der, []byte("openssh-key-v1\x00")) || keyOutsideCertificates(der)
}

// keyOutsideCertificates searches data for a key at every offset except inside certificates:
// the DER certificates at its start, and the certificates in the certificate set of a PKCS#7
// there (D-118: a certificate's own bytes are never read as a key; review 5, R5-M1: everything
// else in a PKCS#7 is searched). Each offset costs a fixed number of header reads (R5-H2).
func keyOutsideCertificates(data []byte) bool {
	skip := certificateRanges(data)
	for i, r := 0, 0; i < len(data); i++ {
		for r < len(skip) && i >= skip[r][1] {
			r++
		}
		if r < len(skip) && i >= skip[r][0] {
			i = skip[r][1] - 1
			continue
		}
		if data[i] != 0x30 {
			continue
		}
		if berKey(data[i:]) {
			return true
		}
		s := cryptobyte.String(data[i:])
		var el cryptobyte.String
		var tag cbasn1.Tag
		if !s.ReadAnyASN1Element(&el, &tag) || tag != cbasn1.SEQUENCE {
			continue
		}
		if k := derKind(el); k == kindPrivateKey || k == kindPKCS12 {
			return true
		}
	}
	return false
}

// berKey reports the start of a BER (indefinite-length) private key or PKCS#12 file, which the
// strict DER parsers cannot read but OpenSSL does (R5-L1): SEQUENCE of indefinite length,
// INTEGER 0, 1 or 3 (PKCS#8 or PKCS#1, SEC1, PFX), then a SEQUENCE, INTEGER or OCTET STRING.
func berKey(b []byte) bool {
	return len(b) >= 6 && b[0] == 0x30 && b[1] == 0x80 && b[2] == 0x02 && b[3] == 0x01 &&
		(b[4] == 0 || b[4] == 1 || b[4] == 3) && (b[5] == 0x30 || b[5] == 0x02 || b[5] == 0x04)
}

// skipCertificates drops the DER certificates and PKCS#7 structures at the start of chunk, so a
// base64 run glued to them starts a line of its own.
func skipCertificates(chunk []byte) []byte {
	for {
		s := cryptobyte.String(chunk)
		var el cryptobyte.String
		var tag cbasn1.Tag
		if !s.ReadAnyASN1Element(&el, &tag) || tag != cbasn1.SEQUENCE {
			return chunk
		}
		if k := derKind(el); k != kindCertificate && k != kindPKCS7 {
			return chunk
		}
		chunk = s
	}
}

// certificateRanges lists the byte ranges of the certificates at the start of data: DER
// certificates one after another, and the certificate elements inside a PKCS#7 among them. The
// rest of a PKCS#7 is not a range, so it is searched.
func certificateRanges(data []byte) [][2]int {
	var out [][2]int
	at := func(sub []byte) int { return cap(data) - cap(sub) } // sub's offset in data (a sub-slice)
	rest := cryptobyte.String(data)
	for {
		var el cryptobyte.String
		var tag cbasn1.Tag
		if !rest.ReadAnyASN1Element(&el, &tag) || tag != cbasn1.SEQUENCE {
			return out
		}
		switch derKind(el) {
		case kindCertificate:
			out = append(out, [2]int{at(el), at(el) + len(el)})
		case kindPKCS7:
			for _, c := range pkcs7Certificates(el) {
				out = append(out, [2]int{at(c), at(c) + len(c)})
			}
		default:
			return out
		}
	}
}

// pkcs7Certificates returns the certificate elements of a PKCS#7 SignedData's certificate set,
// as sub-slices of p7 (other elements of the set are not returned, so they are searched).
func pkcs7Certificates(p7 []byte) [][]byte {
	s := cryptobyte.String(p7)
	var ci, oid, content, sd, certSet cryptobyte.String
	var version int64
	if !s.ReadASN1(&ci, cbasn1.SEQUENCE) || !ci.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) || !isSignedData(oid) ||
		!ci.ReadASN1(&content, cbasn1.Tag(0).ContextSpecific().Constructed()) || !content.ReadASN1(&sd, cbasn1.SEQUENCE) ||
		!sd.ReadASN1Integer(&version) || !sd.SkipASN1(cbasn1.SET) || !sd.SkipASN1(cbasn1.SEQUENCE) ||
		!sd.ReadASN1(&certSet, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return nil
	}
	var out [][]byte
	for !certSet.Empty() {
		var el cryptobyte.String
		var tag cbasn1.Tag
		if !certSet.ReadAnyASN1Element(&el, &tag) {
			break
		}
		if derKind(el) == kindCertificate {
			out = append(out, el)
		}
	}
	return out
}

// base64RunHasKey decodes each run of consecutive base64-looking lines in chunk.
func base64RunHasKey(chunk []byte) bool {
	var run [][]byte
	check := func() bool {
		ok := len(run) > 0 && bareBase64Key(bytes.Join(run, nil))
		run = run[:0]
		return ok
	}
	for _, line := range bytes.Split(chunk, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) > 0 && isBase64Line(line) {
			run = append(run, line)
			continue
		}
		if check() {
			return true
		}
	}
	return check()
}

func isBase64Line(b []byte) bool {
	for _, c := range b {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// jwkMember finds a JWK private or secret member: "d" (RSA, EC, OKP private exponent or key),
// "k" (symmetric key), or the RSA CRT members.
var jwkMember = regexp.MustCompile(`"(?:d|k|p|q|dp|dq|qi)"\s*:`)

// jwkPrivate reports a JSON Web Key (or key set) with private or secret members.
func jwkPrivate(data []byte) bool {
	return bytes.Contains(data, []byte(`"kty"`)) && jwkMember.Match(data)
}

// bareBase64Key decodes base64 (standard or URL alphabet, whitespace ignored) without PEM
// armour and reports a DER private key, PKCS#12 or OpenSSH key body.
func bareBase64Key(data []byte) bool {
	compact := bytes.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, data)
	if len(compact) < 16 {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		der, err := enc.DecodeString(string(compact))
		if err != nil {
			continue
		}
		if blobHasKey(der) {
			return true
		}
	}
	return false
}

// ParsePKCS7 extracts the certificates from a PKCS#7 / CMS SignedData structure (".p7b").
// Signatures are not checked: certificate bundles are usually unsigned.
func ParsePKCS7(data []byte) ([][]byte, error) {
	s := cryptobyte.String(data)
	var ci, oid, content, sd, certSet cryptobyte.String
	var version int64
	if !s.ReadASN1(&ci, cbasn1.SEQUENCE) ||
		!ci.ReadASN1(&oid, cbasn1.OBJECT_IDENTIFIER) || !isSignedData(oid) ||
		!ci.ReadASN1(&content, cbasn1.Tag(0).ContextSpecific().Constructed()) ||
		!content.ReadASN1(&sd, cbasn1.SEQUENCE) ||
		!sd.ReadASN1Integer(&version) ||
		!sd.SkipASN1(cbasn1.SET) || // digestAlgorithms
		!sd.SkipASN1(cbasn1.SEQUENCE) { // encapContentInfo
		return nil, errors.New("malformed PKCS#7 SignedData")
	}
	var out [][]byte
	if !sd.PeekASN1Tag(cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return out, nil
	}
	if !sd.ReadASN1(&certSet, cbasn1.Tag(0).ContextSpecific().Constructed()) {
		return nil, errors.New("malformed PKCS#7 certificate set")
	}
	for !certSet.Empty() {
		var el cryptobyte.String
		var tag cbasn1.Tag
		if !certSet.ReadAnyASN1Element(&el, &tag) {
			return nil, errors.New("malformed PKCS#7 certificate set")
		}
		if tag == cbasn1.SEQUENCE { // skip other CertificateChoices (attribute certificates etc.)
			out = append(out, []byte(el))
		}
		if len(out) > CLIMaxCerts {
			return nil, errors.New("too many certificates in PKCS#7")
		}
	}
	return out, nil
}

//go:generate go run ./testdata/gen -out ./testdata/certs
