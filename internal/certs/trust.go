package certs

import (
	"crypto/x509"
	"fmt"
	"sync"

	"golang.org/x/crypto/x509roots/fallback/bundle"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// BundleLabel names the embedded Mozilla NSS root bundle in reports (D-042).
const BundleLabel = "Mozilla NSS root bundle (golang.org/x/crypto/x509roots/fallback, pinned in go.sum)"

// SystemLabel names the operating system's trust store in reports.
const SystemLabel = "operating system trust store"

// Anchor is one trust anchor.
type Anchor struct {
	Cert  *Cert
	Label string
}

// TrustStore holds the trust anchors used to validate chains.
type TrustStore struct {
	pool    *x509.CertPool
	anchors []Anchor
	labels  map[string]string // SHA-256 -> label
	system  bool
}

// ExtraAnchors are user-supplied anchors (CLI --ca-bundle, portal admin upload).
type ExtraAnchors struct {
	Label string
	PEM   []byte
}

// TrustOptions selects the anchors.
type TrustOptions struct {
	Bundle bool // embedded Mozilla NSS roots
	System bool // operating system store, tried after the explicit anchors
	Extra  []ExtraAnchors
}

type bundleRoot struct {
	cert       *x509.Certificate
	constraint func([]*x509.Certificate) error
	der        []byte
}

var loadBundle = sync.OnceValue(func() []bundleRoot {
	var out []bundleRoot
	for r := range bundle.Roots() {
		c, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			continue
		}
		out = append(out, bundleRoot{cert: c, constraint: r.Constraint, der: r.Certificate})
	}
	return out
})

// NewTrustStore builds a trust store.
func NewTrustStore(r *rules.Rules, o TrustOptions) (*TrustStore, error) {
	ts := &TrustStore{pool: x509.NewCertPool(), labels: map[string]string{}, system: o.System}
	if o.Bundle {
		for _, br := range loadBundle() {
			if br.constraint != nil {
				ts.pool.AddCertWithConstraint(br.cert, br.constraint)
			} else {
				ts.pool.AddCert(br.cert)
			}
			if c, err := Parse(br.der, r); err == nil {
				ts.add(c, BundleLabel)
			}
		}
	}
	for _, e := range o.Extra {
		b, err := ParseBytes(e.Label, e.PEM, ParseOptions{MaxBytes: CLIMaxBytes, MaxCerts: 1000})
		if err != nil {
			return nil, fmt.Errorf("trust anchors: %w", err)
		}
		for _, der := range b.DER {
			c, err := Parse(der, r)
			if err != nil {
				return nil, fmt.Errorf("trust anchors %s: %w", e.Label, err)
			}
			if c.X509 != nil {
				ts.pool.AddCert(c.X509)
			}
			ts.add(c, e.Label)
		}
	}
	return ts, nil
}

func (ts *TrustStore) add(c *Cert, label string) {
	if _, dup := ts.labels[c.SHA256]; dup {
		return
	}
	ts.anchors = append(ts.anchors, Anchor{Cert: c, Label: label})
	ts.labels[c.SHA256] = label
}

// Anchors returns a copy of the explicit anchors with their labels.
func (ts *TrustStore) Anchors() []Anchor { return append([]Anchor(nil), ts.anchors...) }

// Len returns the number of explicit anchors.
func (ts *TrustStore) Len() int { return len(ts.anchors) }

func (ts *TrustStore) label(sha string) (string, bool) {
	l, ok := ts.labels[sha]
	return l, ok
}
