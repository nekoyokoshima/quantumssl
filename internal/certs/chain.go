package certs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Options controls an assessment.
type Options struct {
	Rules *rules.Rules
	Trust *TrustStore
	// Hostname enables the name-mismatch check (rating guide §2.1, M grade).
	Hostname string
	// Now is the clock; tests pin it (spec/TESTING.md §6).
	Now func() time.Time
	// Revocation, when set, runs OCSP and CRL checks over the network with its client and limits
	// (CLI --check-revocation, portal QUANTUMSSL_CHECK_REVOCATION); nil = not checked. One checker
	// is shared by every chain of an endpoint (A5 per-scan budget).
	Revocation *RevocationChecker
}

// Revocation is the outcome of a revocation check.
type Revocation struct {
	Checked bool     `json:"checked"`
	Revoked algo.Tri `json:"revoked"`
	Method  string   `json:"method,omitempty"`
	Detail  string   `json:"detail,omitempty"`
}

// Assessment is the result of inspecting one bundle.
type Assessment struct {
	Source string  `json:"source"`
	Input  []*Cert `json:"input"`
	Leaf   *Cert   `json:"-"`
	// Chain is the validated or best-effort path, leaf first. It ends with the root when known.
	Chain       []*Cert      `json:"chain"`
	RootKnown   bool         `json:"root_known"`
	Trust       rating.Trust `json:"trust"`
	TrustDetail string       `json:"trust_detail,omitempty"`
	TrustAnchor string       `json:"trust_anchor,omitempty"`
	Hostname    string       `json:"hostname,omitempty"`
	Mismatch    bool         `json:"hostname_mismatch"`
	Expired     bool         `json:"expired"`
	NotYetValid bool         `json:"not_yet_valid"`
	Revocation  Revocation   `json:"revocation"`
	// AssessedAt is the clock's time when the assessment ran (CLI --as-of sets it).
	AssessedAt time.Time `json:"assessed_at"`
	Notes      []string  `json:"notes,omitempty"`
}

// Assess parses a bundle, picks the leaf, validates the chain and gathers evidence.
func Assess(ctx context.Context, b *Bundle, o Options) (*Assessment, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	a := &Assessment{Source: b.Name, Hostname: o.Hostname, Notes: append([]string(nil), b.Notes...)}
	for _, der := range b.DER {
		c, err := Parse(der, o.Rules)
		if err != nil {
			a.Notes = append(a.Notes, "Skipped an unparseable certificate: "+err.Error())
			continue
		}
		if c.ParseNote != "" {
			a.Notes = append(a.Notes, "crypto/x509 could not fully parse "+c.Subject+": "+c.ParseNote)
		}
		a.Input = append(a.Input, c)
	}
	if len(a.Input) == 0 {
		return nil, ErrNoCertificates
	}
	a.Leaf = pickLeaf(a.Input)
	now := o.Now().UTC()
	a.AssessedAt = now
	a.Expired = now.After(a.Leaf.NotAfter)
	a.NotYetValid = now.Before(a.Leaf.NotBefore)

	a.validate(o, now)

	if o.Hostname != "" {
		if a.Leaf.X509 == nil {
			a.Notes = append(a.Notes, "The hostname could not be checked: crypto/x509 cannot parse the leaf certificate.")
		} else if err := a.Leaf.X509.VerifyHostname(o.Hostname); err != nil {
			a.Mismatch = true
		}
	}
	a.Revocation = Revocation{Revoked: algo.Unknown}
	if o.Revocation != nil {
		a.Revocation = o.Revocation.check(ctx, now, a)
	}
	return a, nil
}

// pickLeaf returns the first certificate that issued none of the others, preferring non-CAs.
func pickLeaf(certs []*Cert) *Cert {
	issuesOther := func(c *Cert) bool {
		for _, o := range certs {
			if o != c && !o.SelfIssued && bytes.Equal(o.rawIssuer, c.rawSubject) {
				return true
			}
		}
		return false
	}
	var fallback *Cert
	for _, c := range certs {
		if issuesOther(c) {
			continue
		}
		if !c.IsCA {
			return c
		}
		if fallback == nil {
			fallback = c
		}
	}
	if fallback != nil {
		return fallback
	}
	return certs[0]
}

func (a *Assessment) others() []*Cert {
	var out []*Cert
	for _, c := range a.Input {
		if c != a.Leaf {
			out = append(out, c)
		}
	}
	return out
}

// validate sets Trust, Chain and the anchor.
func (a *Assessment) validate(o Options, now time.Time) {
	// Judge trust separately from the leaf's validity period (rating guide §2.1 gives expiry
	// its own grade): use the nearest moment at which the leaf was or will be valid.
	at := now
	switch {
	case a.Expired:
		at = a.Leaf.NotAfter.Add(-time.Second)
	case a.NotYetValid:
		at = a.Leaf.NotBefore.Add(time.Second)
	}
	if a.Leaf.X509 != nil {
		inter := x509.NewCertPool()
		for _, c := range a.others() {
			if c.X509 != nil {
				inter.AddCert(c.X509)
			}
		}
		vo := x509.VerifyOptions{Roots: o.Trust.pool, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
		chains, err := a.Leaf.X509.Verify(vo)
		if err == nil {
			a.useChain(chains[0], o, false)
			return
		}
		var uae x509.UnknownAuthorityError
		if errors.As(err, &uae) && o.Trust.system {
			if sys, serr := x509.SystemCertPool(); serr == nil {
				vo.Roots = sys
				if chains, err2 := a.Leaf.X509.Verify(vo); err2 == nil {
					a.useChain(chains[0], o, true)
					return
				}
			}
		}
		var cie x509.CertificateInvalidError
		var iae x509.InsecureAlgorithmError
		switch {
		case errors.As(err, &iae):
			a.fail(rating.Untrusted, "insecure signature algorithm in the chain ("+iae.Error()+")")
			a.buildPath(o, at)
			return
		case errors.As(err, &cie) && cie.Reason != x509.Expired:
			a.fail(rating.Untrusted, Display(err.Error()))
			a.buildPath(o, at)
			return
		}
	}
	// Unknown authority, unsupported algorithms, or a leaf crypto/x509 cannot parse.
	a.buildPath(o, at)
}

func (a *Assessment) fail(t rating.Trust, detail string) {
	a.Trust, a.TrustDetail = t, detail
}

func (a *Assessment) useChain(chain []*x509.Certificate, o Options, system bool) {
	a.Trust = rating.Trusted
	byDER := map[string]*Cert{}
	for _, c := range a.Input {
		byDER[string(c.DER)] = c
	}
	for _, x := range chain {
		c, ok := byDER[string(x.Raw)]
		if !ok {
			pc, err := Parse(x.Raw, o.Rules)
			if err != nil {
				continue
			}
			c = pc
		}
		a.Chain = append(a.Chain, c)
	}
	root := a.Chain[len(a.Chain)-1]
	a.RootKnown = true
	if l, ok := o.Trust.label(root.SHA256); ok {
		a.TrustAnchor = root.Subject + " (" + l + ")"
	} else if system {
		a.TrustAnchor = root.Subject + " (" + SystemLabel + ")"
	} else {
		a.TrustAnchor = root.Subject
	}
}

// buildPath is QuantumSSL's own path builder, used when crypto/x509 cannot decide: it chains by
// name, checks signatures it can verify (including SLH-DSA via circl), and reports what it could
// not verify instead of calling it untrusted. It does not check name constraints or policies.
func (a *Assessment) buildPath(o Options, at time.Time) {
	decided := a.Trust != ""
	set := func(t rating.Trust, detail string) {
		if !decided {
			a.fail(t, detail)
		}
	}
	candidates := append(a.others(), anchorCerts(o.Trust)...)
	path := []*Cert{a.Leaf}
	cur := a.Leaf
	for depth := 0; depth < 10; depth++ {
		if lbl, ok := o.Trust.label(cur.SHA256); ok && depth > 0 {
			a.Chain, a.RootKnown = path, cur.SelfIssued
			a.TrustAnchor = cur.Subject + " (" + lbl + ")"
			set(rating.Trusted, "verified by the QuantumSSL path builder (no name-constraint or policy checks)")
			return
		}
		if cur.SelfIssued {
			a.Chain, a.RootKnown = path, true
			switch res := checkSignature(cur, cur); {
			case res == sigUnsupported:
				set(rating.Unverifiable, "cannot verify the "+cur.Signature.Name+" self-signature")
			case depth == 0:
				set(rating.Untrusted, "self-signed certificate")
			default:
				set(rating.Untrusted, "unknown CA: root "+cur.Subject+" is not a trust anchor")
			}
			return
		}
		issuer := findIssuer(cur, candidates)
		if issuer == nil {
			a.Chain = path
			if depth == 0 && len(a.Input) == 1 {
				set(rating.IssuerMissing, "only the leaf was supplied; its issuer "+cur.Issuer+" is not available")
			} else {
				set(rating.Untrusted, "unknown CA: issuer "+cur.Issuer+" not found")
			}
			return
		}
		switch checkSignature(cur, issuer) {
		case sigInvalid:
			a.Chain = append(path, issuer)
			set(rating.Untrusted, "signature on "+cur.Subject+" does not verify with "+issuer.Subject)
			return
		case sigUnsupported:
			a.Chain = append(path, issuer)
			a.RootKnown = issuer.SelfIssued
			set(rating.Unverifiable, "cannot verify the "+cur.Signature.Name+" signature on "+cur.Subject)
			return
		}
		if at.Before(issuer.NotBefore) || at.After(issuer.NotAfter) {
			a.Chain = append(path, issuer)
			set(rating.Untrusted, "issuer "+issuer.Subject+" is outside its validity period")
			return
		}
		path = append(path, issuer)
		cur = issuer
		if lbl, ok := o.Trust.label(cur.SHA256); ok {
			a.Chain, a.RootKnown = path, cur.SelfIssued
			a.TrustAnchor = cur.Subject + " (" + lbl + ")"
			set(rating.Trusted, "verified by the QuantumSSL path builder (no name-constraint or policy checks)")
			return
		}
	}
	a.Chain = path
	set(rating.Untrusted, "chain too long")
}

func anchorCerts(ts *TrustStore) []*Cert {
	out := make([]*Cert, 0, len(ts.anchors))
	for _, an := range ts.anchors {
		out = append(out, an.Cert)
	}
	return out
}

func findIssuer(c *Cert, candidates []*Cert) *Cert {
	var nameOnly *Cert
	for _, p := range candidates {
		if p == c || !bytes.Equal(p.rawSubject, c.rawIssuer) {
			continue
		}
		if checkSignature(c, p) == sigOK {
			return p
		}
		if nameOnly == nil {
			nameOnly = p
		}
	}
	return nameOnly
}

type sigResult int

const (
	sigOK sigResult = iota
	sigInvalid
	sigUnsupported
)

// checkSignature verifies child's signature with parent's key.
func checkSignature(child, parent *Cert) sigResult {
	if parent.Key.Family == algo.FamilySLHDSA && child.Signature.Family == algo.FamilySLHDSA {
		if parent.X509 != nil && parent != child && !parent.IsCA {
			return sigInvalid
		}
		return verifySLHDSA(child, parent)
	}
	if child.X509 == nil || parent.X509 == nil {
		return sigUnsupported
	}
	var err error
	if child == parent {
		err = child.X509.CheckSignature(child.X509.SignatureAlgorithm, child.X509.RawTBSCertificate, child.X509.Signature)
	} else {
		err = child.X509.CheckSignatureFrom(parent.X509)
	}
	switch {
	case err == nil:
		return sigOK
	case errors.Is(err, x509.ErrUnsupportedAlgorithm), strings.Contains(err.Error(), "algorithm unimplemented"):
		return sigUnsupported
	}
	var iae x509.InsecureAlgorithmError
	if errors.As(err, &iae) {
		return sigUnsupported // reported through the SHA-1 / MD5 inspection rules
	}
	return sigInvalid
}

func verifySLHDSA(child, parent *Cert) sigResult {
	if child.Signature.Param != parent.Key.Param {
		return sigInvalid
	}
	id, err := slhdsa.IDByName(parent.Key.Param)
	if err != nil {
		return sigUnsupported
	}
	scheme := id.Scheme()
	pk, err := scheme.UnmarshalBinaryPublicKey(parent.spkiKey)
	if err != nil {
		return sigInvalid
	}
	if scheme.Verify(pk, child.tbs, child.sigValue, nil) {
		return sigOK
	}
	return sigInvalid
}

// Fingerprint returns the SHA-256 fingerprint of DER bytes.
func Fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}
