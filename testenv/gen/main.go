//go:build ignore

// Command gen writes the testenv PKI: CA roots, certificate chains, private keys and the
// RFC 5114 DH parameters used by the OpenSSL test servers (testenv/docker-compose.yml).
//
//	go run testenv/gen/main.go -out testenv/pki
//
// The output directory is gitignored: private keys are never committed (CLAUDE.md, D-073).
// Certificates are valid relative to the time of the run, so regenerate before each
// integration run (make testenv-up does).
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/cryptobyte"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

const ocspURL = "http://ocsp.testenv.invalid/" // never contacted (revocation needs --check-revocation)

type node struct {
	cert *x509.Certificate
	der  []byte
	key  crypto.Signer
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func serial() *big.Int {
	return must(rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)))
}

type opts struct {
	notBefore, notAfter time.Time
	noRevocation        bool
	sigAlg              x509.SignatureAlgorithm
}

func issue(cn string, key crypto.Signer, parent *node, ca bool, o opts) *node {
	tmpl := &x509.Certificate{
		SerialNumber:       serial(),
		Subject:            pkix.Name{CommonName: cn, Organization: []string{"QuantumSSL testenv"}},
		NotBefore:          o.notBefore,
		NotAfter:           o.notAfter,
		SignatureAlgorithm: o.sigAlg,
		KeyUsage:           x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
		tmpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if _, isRSA := key.Public().(*rsa.PublicKey); isRSA {
			tmpl.KeyUsage |= x509.KeyUsageKeyEncipherment // RSA key transport (TLS 1.2 and earlier)
		}
	}
	if !o.noRevocation && parent != nil {
		tmpl.OCSPServer = []string{ocspURL}
	}
	if !o.noRevocation && parent == nil && !ca {
		tmpl.OCSPServer = []string{ocspURL} // self-signed leaf
	}
	signer, parentCert := key, tmpl
	if parent != nil {
		signer, parentCert = parent.key, parent.cert
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), signer))
	return &node{cert: must(x509.ParseCertificate(der)), der: der, key: key}
}

func writeFile(path string, data []byte, mode os.FileMode) {
	if err := os.WriteFile(path, data, mode); err != nil {
		log.Fatal(err)
	}
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// server writes <dir>/<name>/cert.pem (the leaf), intermediates.pem (when there are any) and
// key.pem, the files openssl s_server takes as -cert, -cert_chain and -key.
func server(dir, name string, leaf *node, intermediates ...*node) {
	d := filepath.Join(dir, name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		log.Fatal(err)
	}
	writeFile(filepath.Join(d, "cert.pem"), pemBlock("CERTIFICATE", leaf.der), 0o644)
	if len(intermediates) > 0 {
		var out []byte
		for _, c := range intermediates {
			out = append(out, pemBlock("CERTIFICATE", c.der)...)
		}
		writeFile(filepath.Join(d, "intermediates.pem"), out, 0o644)
	}
	// 0644: the servers run as a non-root user inside the container and read the key through a
	// read-only bind mount. These keys exist only for local test servers and are never committed.
	writeFile(filepath.Join(d, "key.pem"), pemBlock("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(leaf.key))), 0o644)
}

func main() {
	out := flag.String("out", "testenv/pki", "output directory")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	valid := opts{notBefore: now.Add(-24 * time.Hour), notAfter: now.AddDate(0, 0, 90)}
	caValid := opts{notBefore: now.AddDate(0, 0, -30), notAfter: now.AddDate(5, 0, 0)}

	rsa3072 := func() crypto.Signer { return must(rsa.GenerateKey(rand.Reader, 3072)) }
	p384 := func() crypto.Signer { return must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)) }
	mldsa87 := func() crypto.Signer { return must(mldsa.GenerateKey(mldsa.MLDSA87())) }

	sha384RSA := caValid
	sha384RSA.sigAlg = x509.SHA384WithRSA
	// RSA 3072 hierarchy, SHA-384 (worked example 2; servers S1, S4, S6, S9, S10, S11).
	rsaRoot := issue("QuantumSSL testenv RSA 3072 Root", rsa3072(), nil, true, sha384RSA)
	rsaInt := issue("QuantumSSL testenv RSA 3072 Intermediate", rsa3072(), rsaRoot, true, sha384RSA)
	leafOpts := valid
	leafOpts.sigAlg = x509.SHA384WithRSA
	server(*out, "rsa3072", issue("localhost (RSA 3072)", rsa3072(), rsaInt, false, leafOpts), rsaInt)
	noRev := leafOpts
	noRev.noRevocation = true
	server(*out, "rsa3072-norevocation", issue("localhost (RSA 3072, no revocation URL)", rsa3072(), rsaInt, false, noRev), rsaInt)
	expired := leafOpts
	expired.notBefore, expired.notAfter = now.AddDate(0, 0, -60), now.AddDate(0, 0, -1)
	server(*out, "rsa3072-expired", issue("localhost (RSA 3072, expired)", rsa3072(), rsaInt, false, expired), rsaInt)
	self := leafOpts
	server(*out, "rsa3072-selfsigned", issue("localhost (RSA 3072, self-signed)", rsa3072(), nil, false, self))

	// RSA 2048 leaf, SHA-256, under the RSA 3072 hierarchy (worked example 1; servers S3, S5).
	sha256Leaf := valid
	sha256Leaf.sigAlg = x509.SHA256WithRSA
	server(*out, "rsa2048", issue("localhost (RSA 2048)", must(rsa.GenerateKey(rand.Reader, 2048)), rsaInt, false, sha256Leaf), rsaInt)

	// P-384 hierarchy, ecdsa-with-SHA384 everywhere (D-018; worked example 5; server S2).
	ecCA := caValid
	ecCA.sigAlg = x509.ECDSAWithSHA384
	ecRoot := issue("QuantumSSL testenv P-384 Root", p384(), nil, true, ecCA)
	ecInt := issue("QuantumSSL testenv P-384 Intermediate", p384(), ecRoot, true, ecCA)
	ecLeaf := valid
	ecLeaf.sigAlg = x509.ECDSAWithSHA384
	server(*out, "p384", issue("localhost (P-384)", p384(), ecInt, false, ecLeaf), ecInt)

	// ML-DSA-87 hierarchy (CNSA 2.0 TLS profile; worked example 4; server S8).
	mlRoot := issue("QuantumSSL testenv ML-DSA-87 Root", mldsa87(), nil, true, caValid)
	mlInt := issue("QuantumSSL testenv ML-DSA-87 Intermediate", mldsa87(), mlRoot, true, caValid)
	server(*out, "mldsa87", issue("localhost (ML-DSA-87)", mldsa87(), mlInt, false, valid), mlInt)

	// S12 (Phase 2.5, rating guide R15): RSA 3072 leaf <- ECDSA P-256 intermediate <- its own
	// RSA 3072 root. The whole hierarchy is valid from before 1 February 2027 to after 1 June
	// 2027 whenever the PKI is generated, so the integration test can assess it on both sides
	// of 15 March 2027 with --as-of.
	r15From, r15To := now.AddDate(0, 0, -30), now.AddDate(1, 0, 0)
	if f := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC); f.Before(r15From) {
		r15From = f
	}
	if u := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC); u.After(r15To) {
		r15To = u
	}
	r15CA := opts{notBefore: r15From, notAfter: r15To.AddDate(1, 0, 0), sigAlg: x509.SHA384WithRSA}
	p256Root := issue("QuantumSSL testenv P-256 Intermediate Root", rsa3072(), nil, true, r15CA)
	p256Int := issue("QuantumSSL testenv P-256 Intermediate", must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), p256Root, true, r15CA)
	r15Leaf := opts{notBefore: r15From, notAfter: r15To, sigAlg: x509.ECDSAWithSHA384}
	server(*out, "p256-intermediate", issue("localhost (RSA 3072, P-256 intermediate)", rsa3072(), p256Int, false, r15Leaf), p256Int)

	var roots []byte
	for _, r := range []*node{rsaRoot, ecRoot, mlRoot, p256Root} {
		roots = append(roots, pemBlock("CERTIFICATE", r.der)...)
	}
	writeFile(filepath.Join(*out, "roots.pem"), roots, 0o644)

	// RFC 5114 §2.3 (IKE group 24) as PKCS#3 DH parameters, from rules (dh_groups.yaml).
	for _, g := range rules.MustLoad().DHGroups() {
		if g.Name != "rfc5114-2048-256" {
			continue
		}
		var b cryptobyte.Builder
		b.AddASN1(0x30, func(b *cryptobyte.Builder) {
			b.AddASN1BigInt(g.Prime())
			b.AddASN1BigInt(g.Generator())
		})
		writeFile(filepath.Join(*out, "dh-rfc5114-2048-256.pem"), pemBlock("DH PARAMETERS", b.BytesOrPanic()), 0o644)
	}
	fmt.Println("testenv PKI written to", *out)
}
