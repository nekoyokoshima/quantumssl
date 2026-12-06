package certs

import (
	"bytes"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// Evidence converts the assessment into rating input.
func (a *Assessment) Evidence() rating.CertEvidence {
	ce := rating.CertEvidence{
		LeafSubject:      a.Leaf.Subject,
		Leaf:             a.Leaf.Key,
		LeafIsCA:         a.Leaf.IsCA,
		Trust:            a.Trust,
		TrustDetail:      a.TrustDetail,
		TrustAnchor:      a.TrustAnchor,
		AnchorKind:       a.anchorKind(),
		AssessedAt:       a.AssessedAt,
		LeafOnly:         len(a.Input) == 1,
		HostnameChecked:  a.Hostname != "" && a.Leaf.X509 != nil,
		HostnameMismatch: a.Mismatch,
		NotYetValid:      a.NotYetValid,
		Expired:          a.Expired,
		Revoked:          a.Revocation.Revoked,
		HasRevocationURL: len(a.Leaf.OCSP) > 0 || len(a.Leaf.CRLDP) > 0,
	}
	if ce.Revoked == "" {
		ce.Revoked = algo.Unknown
	}
	chain := a.Chain
	if len(chain) == 0 {
		chain = []*Cert{a.Leaf}
	}
	top := chain[len(chain)-1]
	hasRoot := a.RootKnown && top.SelfIssued && len(chain) > 1
	end := len(chain)
	if hasRoot {
		end-- // the root's self-signature is excluded (rating guide §3.4)
		k := top.Key
		ce.Root, ce.RootSubject = &k, top.Subject
	} else if a.RootKnown && top.SelfIssued && len(chain) == 1 {
		// A lone self-signed certificate (an uploaded root): its key is the root of trust.
		k := top.Key
		ce.Root, ce.RootSubject = &k, top.Subject
	}
	for i := 1; i < end; i++ {
		ce.Intermediates = append(ce.Intermediates, chain[i].Key)
		ce.IntermediateSubjects = append(ce.IntermediateSubjects, chain[i].Subject)
	}
	for i := 0; i < end; i++ {
		se := rating.SignatureEvidence{Subject: chain[i].Subject, Signature: chain[i].Signature}
		if i+1 < len(chain) {
			k := chain[i+1].Key
			se.SignerKey = &k
		}
		ce.Signatures = append(ce.Signatures, se)
	}
	if len(chain) == 1 && top.SelfIssued {
		// A self-signed leaf: grade its signature, signed by its own key.
		k := top.Key
		ce.Signatures = []rating.SignatureEvidence{{Subject: top.Subject, Signature: top.Signature, SignerKey: &k}}
	}
	if ce.Root != nil {
		// Compared on the raw certificate, never on the display subjects (D-109).
		ce.RootSameAsLeaf = bytes.Equal(top.rawSubject, a.Leaf.rawSubject) && bytes.Equal(top.spkiKey, a.Leaf.spkiKey)
	}
	return ce
}
