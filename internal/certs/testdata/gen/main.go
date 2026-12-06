// Command gen writes the certificate fixtures in internal/certs/testdata/certs.
//
// Run it with `go generate ./internal/certs`. Private keys live only in memory while this runs;
// only certificates are written. Validity periods are fixed so tests can pin the clock at
// 2026-12-04 (spec/TESTING.md §6).
package main

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // DSA fixtures are required by SPEC §11
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5" // #nosec G501 -- MD5 fixture is required by the rating guide §2.1
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	validFrom = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	validTo   = time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
	ocspURL   = []string{"http://ocsp.quantumssl.test"}
	serial    int64
)

// key is a generated key pair; for algorithms crypto/x509 cannot sign with, sign/spki are set.
type key struct {
	name   string
	signer crypto.Signer // nil for DSA and SLH-DSA
	pub    any
	spki   []byte                   // set for DSA and SLH-DSA subject keys
	sign   func(tbs []byte) []byte  // set for DSA and SLH-DSA signing
	sigAlg pkix.AlgorithmIdentifier // used with sign
}

type issued struct {
	der  []byte
	cert *x509.Certificate // nil when crypto/x509 cannot parse it (not used for SLH-DSA)
	key  *key
	tpl  *x509.Certificate
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func rsaKey(bits int) *key {
	k := must(rsa.GenerateKey(rand.Reader, bits))
	return &key{name: fmt.Sprintf("RSA-%d", bits), signer: k, pub: &k.PublicKey}
}

func ecKey(c elliptic.Curve) *key {
	k := must(ecdsa.GenerateKey(c, rand.Reader))
	return &key{name: c.Params().Name, signer: k, pub: &k.PublicKey}
}

func edKey() *key {
	pub, priv := must2(ed25519.GenerateKey(rand.Reader))
	return &key{name: "Ed25519", signer: priv, pub: pub}
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		log.Fatal(err)
	}
	return a, b
}

func mldsaKey(p mldsa.Parameters) *key {
	k := must(mldsa.GenerateKey(p))
	return &key{name: p.String(), signer: k, pub: k.Public()}
}

var (
	oidDSA           = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidDSAWithSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 2}
	oidMD5WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}
	oidSLHSHA2128f   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}
)

type spkiT struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func dsaKey() *key {
	var params dsa.Parameters
	if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L2048N256); err != nil {
		log.Fatal(err)
	}
	priv := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: params}}
	if err := dsa.GenerateKey(priv, rand.Reader); err != nil {
		log.Fatal(err)
	}
	p := must(asn1.Marshal(struct{ P, Q, G *big.Int }{params.P, params.Q, params.G}))
	y := must(asn1.Marshal(priv.Y))
	spki := must(asn1.Marshal(spkiT{pkix.AlgorithmIdentifier{Algorithm: oidDSA, Parameters: asn1.RawValue{FullBytes: p}}, asn1.BitString{Bytes: y, BitLength: 8 * len(y)}}))
	return &key{name: "DSA-2048", spki: spki, sigAlg: pkix.AlgorithmIdentifier{Algorithm: oidDSAWithSHA256},
		sign: func(tbs []byte) []byte {
			h := sha256.Sum256(tbs)
			r, s, err := dsa.Sign(rand.Reader, priv, h[:])
			if err != nil {
				log.Fatal(err)
			}
			return must(asn1.Marshal(struct{ R, S *big.Int }{r, s}))
		}}
}

func slhKey() *key {
	pub, priv := must2(slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f))
	pb := must(pub.MarshalBinary())
	spki := must(asn1.Marshal(spkiT{pkix.AlgorithmIdentifier{Algorithm: oidSLHSHA2128f}, asn1.BitString{Bytes: pb, BitLength: 8 * len(pb)}}))
	return &key{name: "SLH-DSA-SHA2-128f", spki: spki, sigAlg: pkix.AlgorithmIdentifier{Algorithm: oidSLHSHA2128f},
		sign: func(tbs []byte) []byte {
			return must(slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(tbs), nil))
		}}
}

type opts struct {
	cn       string
	ca       bool
	noOCSP   bool
	from, to time.Time
	sigAlg   x509.SignatureAlgorithm
	md5      bool // sign with MD5WithRSA (crypto/x509 refuses)
}

// issue creates a certificate for subject signed by parent (nil = self-signed).
func issue(subject *key, parent *issued, o opts) *issued {
	serial++
	if o.from.IsZero() {
		o.from, o.to = validFrom, validTo
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: o.cn, Organization: []string{"QuantumSSL test fixtures"}},
		NotBefore:             o.from,
		NotAfter:              o.to,
		SignatureAlgorithm:    o.sigAlg,
		BasicConstraintsValid: true,
		IsCA:                  o.ca,
		SubjectKeyId:          must(randomID()),
	}
	if o.ca {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.DNSNames = []string{o.cn}
		if !o.noOCSP {
			tpl.OCSPServer = ocspURL
		}
	}
	parentTpl, signerKey := tpl, subject
	if parent != nil {
		parentTpl, signerKey = parent.tpl, parent.key
	}
	needRebuild := subject.spki != nil || signerKey.sign != nil || o.md5
	if !needRebuild {
		der := must(x509.CreateCertificate(rand.Reader, tpl, parentTpl, subject.pub, signerKey.signer))
		return &issued{der: der, cert: must(x509.ParseCertificate(der)), key: subject, tpl: tpl}
	}
	// Let crypto/x509 encode the TBS with placeholder keys, then swap in the real subject key
	// and signature algorithm and sign it ourselves.
	ph := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tpl.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	der := must(x509.CreateCertificate(rand.Reader, tpl, parentTpl, &ph.PublicKey, ph))
	var sigAlg pkix.AlgorithmIdentifier
	var sign func([]byte) []byte
	switch {
	case o.md5:
		rk := signerKey.signer.(*rsa.PrivateKey)
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidMD5WithRSA, Parameters: asn1.NullRawValue}
		sign = func(tbs []byte) []byte {
			h := md5.Sum(tbs) // #nosec G401 -- MD5 fixture
			return must(rsa.SignPKCS1v15(rand.Reader, rk, crypto.MD5, h[:]))
		}
	case signerKey.sign != nil:
		sigAlg, sign = signerKey.sigAlg, signerKey.sign
	case signerKey.signer != nil:
		rk, ok := signerKey.signer.(*rsa.PrivateKey)
		if !ok {
			log.Fatalf("issue %s: only RSA issuers can sign rebuilt certificates", o.cn)
		}
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, Parameters: asn1.NullRawValue}
		sign = func(tbs []byte) []byte {
			h := sha512.Sum384(tbs)
			return must(rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA384, h[:]))
		}
	default:
		log.Fatalf("issue %s: no way to sign", o.cn)
	}
	spki := subject.spki
	if spki == nil {
		spki = must(x509.MarshalPKIXPublicKey(subject.pub))
	}
	out := rebuild(der, sigAlg, spki, sign)
	return &issued{der: out, key: subject, tpl: tpl}
}

func randomID() ([]byte, error) {
	b := make([]byte, 20)
	_, err := rand.Read(b)
	return b, err
}

// rebuild re-encodes a certificate with a new signature algorithm, optionally a new SPKI, and a
// fresh signature over the new TBS.
func rebuild(der []byte, sigAlg pkix.AlgorithmIdentifier, spki []byte, sign func([]byte) []byte) []byte {
	s := cryptobyte.String(der)
	var cert, tbs cryptobyte.String
	if !s.ReadASN1(&cert, cbasn1.SEQUENCE) || !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) {
		log.Fatal("rebuild: bad certificate")
	}
	var version, serialEl, oldAlg, issuer, validity, subject, oldSPKI cryptobyte.String
	if !tbs.ReadASN1Element(&version, cbasn1.Tag(0).ContextSpecific().Constructed()) ||
		!tbs.ReadASN1Element(&serialEl, cbasn1.INTEGER) ||
		!tbs.ReadASN1Element(&oldAlg, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&issuer, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&validity, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&subject, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&oldSPKI, cbasn1.SEQUENCE) {
		log.Fatal("rebuild: bad TBS")
	}
	alg := must(asn1.Marshal(sigAlg))
	if spki == nil {
		spki = oldSPKI
	}
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		for _, el := range [][]byte{version, serialEl, alg, issuer, validity, subject, spki, tbs} {
			b.AddBytes(el)
		}
	})
	newTBS := must(b.Bytes())
	sig := sign(newTBS)
	out := cryptobyte.NewBuilder(nil)
	out.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddBytes(newTBS)
		b.AddBytes(alg)
		b.AddASN1BitString(sig)
	})
	return must(out.Bytes())
}

func writePEM(dir, name string, certs ...*issued) {
	var buf []byte
	for _, c := range certs {
		buf = append(buf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})...)
	}
	if err := os.WriteFile(filepath.Join(dir, name), buf, 0o600); err != nil {
		log.Fatal(err)
	}
}

func writeDER(dir, name string, der []byte) {
	if err := os.WriteFile(filepath.Join(dir, name), der, 0o600); err != nil {
		log.Fatal(err)
	}
}

// pkcs7 builds a certs-only PKCS#7 SignedData (".p7b").
func pkcs7(certs ...*issued) []byte {
	b := cryptobyte.NewBuilder(nil)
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
					for _, c := range certs {
						b.AddBytes(c.der)
					}
				})
				b.AddASN1(cbasn1.SET, func(*cryptobyte.Builder) {})
			})
		})
	})
	return must(b.Bytes())
}

// chain3 issues root -> intermediate -> leaf with one key type and signature algorithm.
func chain3(name string, root, inter, leaf *key, alg x509.SignatureAlgorithm, lo opts) (r, i, l *issued) {
	r = issue(root, nil, opts{cn: "QuantumSSL test root " + name, ca: true, sigAlg: alg})
	i = issue(inter, r, opts{cn: "QuantumSSL test intermediate " + name, ca: true, sigAlg: alg})
	lo.cn, lo.sigAlg = name+".quantumssl.test", alg
	l = issue(leaf, i, lo)
	return r, i, l
}

func main() {
	out := flag.String("out", "testdata/certs", "output directory")
	only := flag.String("only", "", `write one set only: "hostile" (plan 3b §7.7) or "unicode" (D-109) leaves every other fixture as it is`)
	flag.Parse()
	if err := os.MkdirAll(*out, 0o750); err != nil {
		log.Fatal(err)
	}
	switch *only {
	case "":
	case "hostile":
		hostile(*out)
		fmt.Printf("wrote the hostile fixtures to %s\n", *out)
		return
	case "unicode":
		unicodeSet(*out)
		fmt.Printf("wrote the Unicode fixtures to %s\n", *out)
		return
	default:
		log.Fatalf("-only %q: want hostile or unicode", *only)
	}
	var roots []*issued
	add := func(name string, r, i, l *issued) {
		roots = append(roots, r)
		writePEM(*out, name+".pem", l, i)
	}

	rsa4096 := rsaKey(4096)
	rsa2048i := rsaKey(2048)

	// Worked example 1 chain: RSA 2048 leaf, SHA-256, RSA 4096 root.
	r, i, l := chain3("rsa2048", rsa4096, rsa2048i, rsaKey(2048), x509.SHA256WithRSA, opts{})
	add("rsa2048", r, i, l)
	r2048root := r
	i2048 := i

	r, i, l = chain3("rsa3072", rsaKey(3072), rsaKey(3072), rsaKey(3072), x509.SHA384WithRSA, opts{})
	add("rsa3072", r, i, l)
	rsa3072Root, rsa3072Inter := r, i

	r, i, l = chain3("rsa4096", rsaKey(4096), rsaKey(4096), rsaKey(4096), x509.SHA384WithRSA, opts{})
	add("rsa4096", r, i, l)

	p384root, p384inter := ecKey(elliptic.P384()), ecKey(elliptic.P384())
	r, i, l = chain3("p384", p384root, p384inter, ecKey(elliptic.P384()), x509.ECDSAWithSHA384, opts{})
	add("p384", r, i, l)
	p384Root, p384Inter := r, i

	lp256 := issue(ecKey(elliptic.P256()), p384Inter, opts{cn: "p256.quantumssl.test", sigAlg: x509.ECDSAWithSHA384})
	writePEM(*out, "p256.pem", lp256, p384Inter)

	r, i, l = chain3("p521", ecKey(elliptic.P521()), ecKey(elliptic.P521()), ecKey(elliptic.P521()), x509.ECDSAWithSHA512, opts{})
	add("p521", r, i, l)

	r, i, l = chain3("ed25519", edKey(), edKey(), edKey(), x509.PureEd25519, opts{})
	add("ed25519", r, i, l)

	ldsa := issue(dsaKey(), rsa3072Inter, opts{cn: "dsa.quantumssl.test", sigAlg: x509.SHA384WithRSA})
	writePEM(*out, "dsa.pem", ldsa, rsa3072Inter)

	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		name := map[string]string{"ML-DSA-44": "mldsa44", "ML-DSA-65": "mldsa65", "ML-DSA-87": "mldsa87"}[p.String()]
		r, i, l = chain3(name, mldsaKey(p), mldsaKey(p), mldsaKey(p), x509.UnknownSignatureAlgorithm, opts{})
		add(name, r, i, l)
		if name == "mldsa87" {
			writePEM(*out, "mldsa87-leaf-only.pem", l)
			writeDER(*out, "mldsa87-leaf.der", l.der)
			writeDER(*out, "mldsa87-chain.p7b", pkcs7(l, i))
			writePEM(*out, "root-mldsa87-ca.pem", r)
		}
	}

	slhRoot := slhKey()
	sr := issue(slhRoot, nil, opts{cn: "QuantumSSL test root slhdsa", ca: true})
	si := issue(slhKey(), sr, opts{cn: "QuantumSSL test intermediate slhdsa", ca: true})
	sl := issue(slhKey(), si, opts{cn: "slhdsa.quantumssl.test"})
	roots = append(roots, sr)
	writePEM(*out, "slhdsa.pem", sl, si)

	// SHA-1 chain (T) under the RSA 4096 root.
	i1 := issue(rsaKey(2048), r2048root, opts{cn: "QuantumSSL test intermediate sha1", ca: true, sigAlg: x509.SHA1WithRSA})
	l1 := issue(rsaKey(2048), i1, opts{cn: "sha1.quantumssl.test", sigAlg: x509.SHA1WithRSA})
	writePEM(*out, "sha1.pem", l1, i1)

	lmd5 := issue(rsaKey(2048), i2048, opts{cn: "md5.quantumssl.test", md5: true})
	writePEM(*out, "md5.pem", lmd5, i2048)

	l1024 := issue(rsaKey(1024), i2048, opts{cn: "rsa1024.quantumssl.test", sigAlg: x509.SHA256WithRSA})
	writePEM(*out, "rsa1024.pem", l1024, i2048)

	lexp := issue(rsaKey(3072), rsa3072Inter, opts{cn: "expired.quantumssl.test", sigAlg: x509.SHA384WithRSA,
		from: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), to: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)})
	writePEM(*out, "expired.pem", lexp, rsa3072Inter)

	lnyv := issue(rsaKey(3072), rsa3072Inter, opts{cn: "notyetvalid.quantumssl.test", sigAlg: x509.SHA384WithRSA,
		from: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), to: time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC)})
	writePEM(*out, "notyetvalid.pem", lnyv, rsa3072Inter)

	ss := issue(ecKey(elliptic.P384()), nil, opts{cn: "selfsigned.quantumssl.test", sigAlg: x509.ECDSAWithSHA384})
	writePEM(*out, "selfsigned.pem", ss)

	// A chain whose root is deliberately not in roots.pem (unknown CA).
	_, ui, ul := chain3("unknownca", ecKey(elliptic.P384()), ecKey(elliptic.P384()), ecKey(elliptic.P384()), x509.ECDSAWithSHA384, opts{})
	writePEM(*out, "unknownca.pem", ul, ui)

	lnr := issue(ecKey(elliptic.P384()), p384Inter, opts{cn: "norevocation.quantumssl.test", sigAlg: x509.ECDSAWithSHA384, noOCSP: true})
	writePEM(*out, "norevocation.pem", lnr, p384Inter)

	// Phase 2.5, rating guide R15 (Chrome's ECDSA P-256 CA distrust) and worked examples 7-10.
	// RSA 3072 leaf <- P-256 intermediate (ecdsa-with-SHA384) <- RSA 3072 root.
	pr := issue(rsaKey(3072), nil, opts{cn: "QuantumSSL test root p256-intermediate", ca: true, sigAlg: x509.SHA384WithRSA})
	pi := issue(ecKey(elliptic.P256()), pr, opts{cn: "QuantumSSL test intermediate P-256", ca: true, sigAlg: x509.SHA384WithRSA})
	pl := issue(rsaKey(3072), pi, opts{cn: "p256-intermediate.quantumssl.test", sigAlg: x509.ECDSAWithSHA384})
	add("p256-intermediate", pr, pi, pl)
	// RSA 3072 leaf <- RSA 3072 intermediate <- P-256 root.
	r = issue(ecKey(elliptic.P256()), nil, opts{cn: "QuantumSSL test root P-256", ca: true, sigAlg: x509.ECDSAWithSHA384})
	i = issue(rsaKey(3072), r, opts{cn: "QuantumSSL test intermediate p256-root", ca: true, sigAlg: x509.ECDSAWithSHA384})
	l = issue(rsaKey(3072), i, opts{cn: "p256-root.quantumssl.test", sigAlg: x509.SHA384WithRSA})
	add("p256-root", r, i, l)
	// ECDSA P-256 leaf under the RSA 3072 hierarchy (worked example 10: no R15, Chrome leaf finding).
	lpr := issue(ecKey(elliptic.P256()), rsa3072Inter, opts{cn: "p256-leaf-rsa-ca.quantumssl.test", sigAlg: x509.SHA384WithRSA})
	writePEM(*out, "p256-leaf-rsa-ca.pem", lpr, rsa3072Inter)

	_ = rsa3072Root
	_ = p384Root
	writePEM(*out, "roots.pem", roots...)
	hostile(*out)
	unicodeSet(*out)
	fmt.Printf("wrote fixtures to %s\n", *out)
}
