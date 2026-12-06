package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net/url"
	"strings"
)

// hostile writes hostile.pem: a leaf and its own CA whose subject fields, SANs and extensions
// hold markup, control and invisible characters, very long values and IDN look-alikes
// (docs/plans/phase-3b.md §7.7). The reports must print all of it safely. The CA is not in
// roots.pem, so the chain is untrusted (grade T).
func hostile(dir string) {
	caKey := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9001),
		Subject: pkix.Name{CommonName: "QuantumSSL hostile CA <b>bold</b> | pipe",
			Organization: []string{"QuantumSSL test fixtures"}},
		NotBefore: validFrom, NotAfter: validTo, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: must(randomID()),
	}
	caDER := must(x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey))
	ca := &issued{der: caDER, tpl: caTpl}

	var sans []string
	for i := range 200 {
		sans = append(sans, fmt.Sprintf("san%d.hostile.quantumssl.test", i))
	}
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 57) + ".test"
	sans = append([]string{
		"hostile.quantumssl.test",
		"<script>alert(1)</script>.hostile.quantumssl.test",
		`"><img src=x onerror=alert(1)>.hostile.quantumssl.test`,
		"xn--bcher-kva.example",    // bücher.example
		"xn--pple-43d.com",         // аpple.com with a Cyrillic а
		"xn--zz.example",           // invalid Punycode
		"xn--4dbrk0ce.example",     // a right-to-left (Hebrew) label
		long,                       // 253 characters
		"[x](javascript:alert(1))", // Markdown link syntax
	}, sans...)
	js := must(url.Parse("javascript:alert(1)"))
	leafKey := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9002),
		Subject: pkix.Name{
			CommonName:         "<script>alert(1)</script>",
			Organization:       []string{`"><img src=x onerror=alert(1)>`},
			OrganizationalUnit: []string{"[x](javascript:alert(1)) | a | b | `code` **b** # h <!--"},
			Locality:           []string{"\u202eevil\u202c \u2066iso\u2069 zero\u200bwidth \ufeff tag\U000E0041 nul\x00 bell\x07 \x1b[31mred\x1b[0m"},
			Province:           []string{strings.Repeat("Long value ", 1000)},
			Country:            []string{"ZZ"},
		},
		NotBefore: validFrom, NotAfter: validTo,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: sans, URIs: []*url.URL{js}, EmailAddresses: []string{"<b>x</b>@hostile.quantumssl.test"},
		OCSPServer:            []string{"http://ocsp.quantumssl.test/<script>"},
		CRLDistributionPoints: []string{"javascript:alert(1)"},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
			Value: must(asn1.Marshal(strings.Repeat("<script>", 250)))}},
		SubjectKeyId: must(randomID()),
	}
	leafDER := must(x509.CreateCertificate(rand.Reader, leafTpl, caTpl, &leafKey.PublicKey, caKey))
	writePEM(dir, "hostile.pem", &issued{der: leafDER}, ca)
}

// unicodeSet writes unicode.pem (DECISIONS D-109): a three-certificate chain whose subjects keep
// printable Unicode and hide everything else. The root's subject is Hebrew, the intermediate's CN
// is 1,000 characters long, and the leaf has a Cyrillic CN, a right-to-left override inside O=,
// zero-width characters in OU=, a flood of combining marks in L= and invisible letters, marks and
// variation selectors in ST= (review 4). The root is not in
// roots.pem, so the chain is untrusted (grade T).
func unicodeSet(dir string) {
	rootKey := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	rootTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9101),
		Subject:      pkix.Name{CommonName: "רשות אישורים לבדיקה", Organization: []string{"בדיקות QuantumSSL"}},
		NotBefore:    validFrom, NotAfter: validTo, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: must(randomID()),
	}
	rootDER := must(x509.CreateCertificate(rand.Reader, rootTpl, rootTpl, &rootKey.PublicKey, rootKey))
	root := &issued{der: rootDER, tpl: rootTpl}

	interKey := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	interTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9102),
		Subject:      pkix.Name{CommonName: strings.Repeat("Long CA name ", 76) + "end.", Organization: []string{"QuantumSSL test fixtures"}},
		NotBefore:    validFrom, NotAfter: validTo, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: must(randomID()),
	}
	interDER := must(x509.CreateCertificate(rand.Reader, interTpl, rootTpl, &interKey.PublicKey, rootKey))
	inter := &issued{der: interDER, tpl: interTpl}

	leafKey := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9103),
		Subject: pkix.Name{
			CommonName:         "Тестовый сервер",
			Organization:       []string{"Acme \u202etxt.exe\u202c Ltd"},
			OrganizationalUnit: []string{"zero\u200bwidth\u200c\u200djoin\u2060er\ufeff"},
			Locality:           []string{"Z" + strings.Repeat("\u0301\u0308\u0323", 20) + "algo"},
			// Invisible letters and marks (review 4, R4-L2): Hangul fillers, the combining
			// grapheme joiner, U+180E, variation selectors and a tag character.
			Province: []string{"in\u115fvis\u1160ible\u3164 fill\uffa0er\u034f mvs\u180e vs\ufe0f\ufe00\U000e0100\U000e01ef tag\U000e0041"},
		},
		NotBefore: validFrom, NotAfter: validTo,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"unicode.quantumssl.test", "xn--e1afmkfd.example"}, SubjectKeyId: must(randomID()),
	}
	leafDER := must(x509.CreateCertificate(rand.Reader, leafTpl, interTpl, &leafKey.PublicKey, interKey))
	writePEM(dir, "unicode.pem", &issued{der: leafDER}, inter, root)
}
