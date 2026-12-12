package rating

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// predResult is the outcome of a named condition.
type predResult struct {
	fires    bool
	unknown  bool // could not be determined (never treated as a pass)
	evidence string
}

func yes(evidence string) predResult { return predResult{fires: true, evidence: evidence} }

var no = predResult{}

// predicates are the conditions named in rating.yaml (caps and certificate inspection).
var predicates = map[string]func(*evalCtx) predResult{
	// Certificate inspection (rating guide §2.1).
	"hostname_mismatch": func(c *evalCtx) predResult {
		if c.cert.HostnameChecked && c.cert.HostnameMismatch {
			return yes("hostname does not match the certificate")
		}
		return no
	},
	"chain_untrusted": func(c *evalCtx) predResult {
		if c.cert.Trust == Untrusted {
			return yes(c.cert.TrustDetail)
		}
		return no
	},
	"sha1_signature_below_root": func(c *evalCtx) predResult {
		return anySignature(c, func(s SignatureEvidence) bool { return s.Signature.Hash == "SHA-1" })
	},
	"leaf_not_yet_valid": func(c *evalCtx) predResult { return flag(c.cert.NotYetValid, "not yet valid") },
	"leaf_expired":       func(c *evalCtx) predResult { return flag(c.cert.Expired, "expired") },
	"leaf_revoked":       func(c *evalCtx) predResult { return flag(c.cert.Revoked == algo.Yes, "revoked") },
	"md2_or_md5_signature": func(c *evalCtx) predResult {
		return anySignature(c, func(s SignatureEvidence) bool { return s.Signature.Hash == "MD5" || s.Signature.Hash == "MD2" })
	},
	"insecure_key": func(c *evalCtx) predResult {
		for _, k := range chainKeys(c.cert) {
			if insecure(k) {
				return yes(k.String() + reasonSuffix(k))
			}
		}
		return no
	},

	// Caps (rating guide §4).
	"ssl2_or_ssl3_accepted": func(c *evalCtx) predResult { return anyProtocol(c, algo.SSL2, algo.SSL3) },
	"anon_null_or_export_accepted": func(c *evalCtx) predResult {
		for _, k := range c.endpoint.KeyExchanges {
			if k.Kind == algo.KexAnonymous || k.Kind == algo.KexNull || k.Kind == algo.KexExport {
				return yes(k.String())
			}
		}
		for _, ci := range c.endpoint.Ciphers {
			if ci == "NULL" || ci == "EXPORT" {
				return yes(ci)
			}
		}
		return no
	},
	"tls10_or_tls11_accepted": func(c *evalCtx) predResult { return anyProtocol(c, algo.TLS10, algo.TLS11) },
	"rc4_or_3des_accepted": func(c *evalCtx) predResult {
		for _, ci := range c.endpoint.Ciphers {
			if ci == "RC4" || ci == "3DES-EDE" {
				return yes(ci)
			}
		}
		return no
	},
	"kex_row_score_at_most_20": func(c *evalCtx) predResult {
		for i, k := range c.endpoint.KeyExchanges {
			if s := c.kexScores[i]; s >= 0 && s <= 20 {
				return yes(k.String())
			}
		}
		return no
	},
	"no_pqc_group_accepted": func(c *evalCtx) predResult {
		if len(pqcGroups(c)) == 0 {
			return yes("no ML-KEM group accepted")
		}
		return no
	},
	"pqc_and_classical_accepted": func(c *evalCtx) predResult {
		if len(pqcGroups(c)) == 0 {
			return no
		}
		var classical []string
		for i, k := range c.endpoint.KeyExchanges {
			if c.kexScores[i] >= 0 && !c.e.rules.IsPQC(k) {
				classical = append(classical, k.String())
			}
		}
		if len(classical) > 0 {
			return yes("classical: " + strings.Join(classical, ", "))
		}
		return no
	},
	"pqc_only_below_90": func(c *evalCtx) predResult {
		idx := pqcGroups(c)
		if len(idx) == 0 {
			return no
		}
		for _, i := range idx {
			if c.kexScores[i] >= 90 {
				return no
			}
		}
		names := make([]string, 0, len(idx))
		for _, i := range idx {
			names = append(names, c.endpoint.KeyExchanges[i].String())
		}
		return yes("best PQC group(s) below 90: " + strings.Join(names, ", "))
	},
	"chain_key_not_cnsa": func(c *evalCtx) predResult {
		return anyLeafOrIntermediate(c, func(k algo.Key) bool {
			switch k.Family {
			case algo.FamilyDSA, algo.FamilyEd25519, algo.FamilyEd448:
				return true
			case algo.FamilyECDSA:
				return k.Curve != "P-384" && k.Curve != "P-521"
			}
			return false
		})
	},
	"chain_key_dsa_or_non_nist_curve": func(c *evalCtx) predResult {
		return anyLeafOrIntermediate(c, func(k algo.Key) bool {
			switch k.Family {
			case algo.FamilyDSA:
				return true
			case algo.FamilyECDSA:
				return !slices.Contains([]string{"P-224", "P-256", "P-384", "P-521"}, k.Curve)
			}
			return false
		})
	},
	"root_below_base_cnsa2": func(c *evalCtx) predResult {
		return root(c, func(k algo.Key) bool {
			switch k.Family {
			case algo.FamilyRSA:
				return k.Bits >= 2048 && k.Bits < 3072
			case algo.FamilyECDSA:
				return k.Curve == "P-256" || k.Curve == "P-224" || k.Curve == "secp256k1" || strings.HasPrefix(k.Curve, "brainpoolP256")
			case algo.FamilyEd25519, algo.FamilyEd448:
				return true
			}
			return false
		})
	},
	"root_is_rsa2048": func(c *evalCtx) predResult {
		return root(c, func(k algo.Key) bool { return k.Family == algo.FamilyRSA && k.Bits >= 2048 && k.Bits < 3072 })
	},
	"root_weaker_than_rsa2048": func(c *evalCtx) predResult {
		return root(c, func(k algo.Key) bool {
			switch k.Family {
			case algo.FamilyRSA:
				return k.Bits < 2048
			case algo.FamilyDSA:
				return true
			case algo.FamilyECDSA:
				return k.Bits > 0 && k.Bits < 224
			}
			return k.Weak
		})
	},
	"tls13_not_supported": func(c *evalCtx) predResult {
		if !slices.Contains(c.endpoint.Protocols, algo.TLS13) {
			return yes("TLS 1.3 not accepted")
		}
		return no
	},
	"leaf_has_no_crl_dp_or_ocsp": func(c *evalCtx) predResult {
		return flag(!c.cert.HasRevocationURL, "no CRL distribution point or OCSP URL in the leaf certificate")
	},
	// R15 (rating guide §4, DECISIONS D-083): the ECDSA P-256 CA distrust of Chrome, Edge and Apple. A
	// private anchor gets a WEAK finding and a note, never this cap (D-083, D-152).
	"ca_key_p256_public_chain": func(c *evalCtx) predResult {
		st := c.e.chromeP256(c)
		switch {
		case st.unknown && len(st.subjects) == 0:
			return predResult{unknown: true, evidence: "the root is not known, so not every CA key in the chain could be checked for ECDSA P-256"}
		case st.unknown:
			return predResult{unknown: true, evidence: "an ECDSA P-256 CA key is present but the assessment time is unknown"}
		case len(st.subjects) == 0 || c.cert.AnchorKind == AnchorPrivate:
			return no
		}
		return yes(st.evidence())
	},
	// The T grade from 15 March 2027 for chains that end at a public root.
	"p256_ca_distrusted_by_chrome": func(c *evalCtx) predResult {
		st := c.e.chromeP256(c)
		if st.unknown || len(st.subjects) == 0 || c.cert.AnchorKind != AnchorPublic || !st.passed {
			return no
		}
		return yes(st.evidence())
	},
	"early_data_offered": func(c *evalCtx) predResult {
		switch c.endpoint.EarlyData {
		case algo.Yes:
			return yes("server offers early_data")
		case algo.No:
			return no
		}
		return predResult{unknown: true}
	},
}

// requirements are the A+ conditions named in rating.yaml. Each returns ok, or why not.
var requirements = map[string]func(*evalCtx) (bool, string){
	"grade_is_a_without_caps": func(c *evalCtx) (bool, string) {
		if c.scoreGrade == "A" && len(c.capsFired) == 0 {
			return true, ""
		}
		return false, "grade is not A without caps"
	},
	"tls13_only": func(c *evalCtx) (bool, string) {
		for _, p := range c.endpoint.Protocols {
			if p != algo.TLS13 {
				return false, "protocols other than TLS 1.3 are accepted (" + p + ")"
			}
		}
		return true, ""
	},
	"every_accepted_group_scores_100": func(c *evalCtx) (bool, string) {
		for i, k := range c.endpoint.KeyExchanges {
			if c.kexScores[i] != 100 {
				return false, "key exchange " + k.String() + " scores below 100"
			}
		}
		return true, ""
	},
	"every_cipher_is_aes256gcm": func(c *evalCtx) (bool, string) {
		for _, ci := range c.endpoint.Ciphers {
			if ci != "AES-256-GCM" {
				return false, "cipher " + ci + " is not AES-256-GCM"
			}
		}
		return true, ""
	},
	"leaf_and_every_chain_signature_score_100": func(c *evalCtx) (bool, string) {
		if c.leafScore != 100 {
			return false, "leaf key " + c.cert.Leaf.String() + " scores below 100"
		}
		if len(c.sigScores) == 0 {
			return false, "no chain signatures were assessed"
		}
		for i, s := range c.sigScores {
			if s != 100 {
				return false, "signature " + c.cert.Signatures[i].Signature.Name + " on " + c.cert.Signatures[i].Subject + " scores below 100"
			}
		}
		return true, ""
	},
	// An untrusted chain is already grade T (with an "if trusted" grade); what blocks A+ is
	// trust that could not be determined (issuer missing, unverifiable signature).
	"chain_trust_determined": func(c *evalCtx) (bool, string) {
		if c.cert.Trust == Trusted || c.cert.Trust == Untrusted {
			return true, ""
		}
		return false, "chain trust could not be determined (" + string(c.cert.Trust) + ")"
	},
	"nothing_unknown": func(c *evalCtx) (bool, string) {
		if len(c.unknowns) == 0 && len(c.blocked) == 0 {
			return true, ""
		}
		return false, "some checks could not be determined: " + strings.Join(append(slices.Clone(c.unknowns), c.blocked...), "; ")
	},
}

func flag(b bool, evidence string) predResult {
	if b {
		return yes(evidence)
	}
	return no
}

func anyProtocol(c *evalCtx, ids ...string) predResult {
	for _, p := range c.endpoint.Protocols {
		if slices.Contains(ids, p) {
			return yes(p)
		}
	}
	return no
}

func anySignature(c *evalCtx, f func(SignatureEvidence) bool) predResult {
	for _, s := range c.cert.Signatures {
		if f(s) {
			return yes(s.Signature.Name + " on " + s.Subject)
		}
	}
	return no
}

func pqcGroups(c *evalCtx) []int {
	var idx []int
	for i, k := range c.endpoint.KeyExchanges {
		if c.e.rules.IsPQC(k) && c.kexScores[i] >= 0 {
			idx = append(idx, i)
		}
	}
	return idx
}

func anyLeafOrIntermediate(c *evalCtx, f func(algo.Key) bool) predResult {
	if f(c.cert.Leaf) {
		return yes("leaf key " + c.cert.Leaf.String())
	}
	for _, k := range c.cert.Intermediates {
		if f(k) {
			return yes("intermediate key " + k.String())
		}
	}
	return no
}

func root(c *evalCtx, f func(algo.Key) bool) predResult {
	if c.cert.Root == nil {
		return no
	}
	if f(*c.cert.Root) {
		return yes("root key " + c.cert.Root.String())
	}
	return no
}

// p256State is what R15 needs: which CA certificates have an ECDSA P-256 key, and where the
// assessment time sits relative to Chrome's deadline (deadlines.yaml, rules.ChromeP256Deadline).
type p256State struct {
	subjects []string
	deadline rules.Deadline
	days     int
	passed   bool
	// unknown: the chain's CA certificates are not all known (no root), and none of the known
	// ones is P-256; or a P-256 CA is present but the assessment time is unknown.
	unknown bool
}

func (s p256State) evidence() string {
	what := s.subjects[0] + " has an ECDSA P-256 key"
	if len(s.subjects) > 1 {
		what = strings.Join(s.subjects, ", ") + " have ECDSA P-256 keys"
	}
	if s.passed {
		return fmt.Sprintf("%s; Chrome, Edge and Apple have blocked P-256 CA keys since %s", what, s.deadline.Display)
	}
	return fmt.Sprintf("%s; Chrome, Edge and Apple block P-256 CA keys from %s (%s left; Chrome says the date may move earlier)", what, s.deadline.Display, Days(s.days))
}

// isP256 reports whether a key is ECDSA on P-256 (secp256r1).
func isP256(k algo.Key) bool { return k.Family == algo.FamilyECDSA && k.Curve == "P-256" }

// p256CAs lists the CA certificates (leaf when it is a CA, intermediates, root) with a P-256 key.
func p256CAs(ce *CertEvidence) []string {
	var out []string
	if ce.LeafIsCA && isP256(ce.Leaf) {
		out = append(out, ce.LeafSubject)
	}
	for i, k := range ce.Intermediates {
		if isP256(k) {
			name := "intermediate"
			if i < len(ce.IntermediateSubjects) {
				name = ce.IntermediateSubjects[i]
			}
			out = append(out, name)
		}
	}
	if ce.Root != nil && isP256(*ce.Root) && !(ce.LeafIsCA && ce.RootSameAsLeaf && isP256(ce.Leaf)) {
		out = append(out, ce.RootSubject)
	}
	return out
}

func (e *Engine) chromeP256(c *evalCtx) p256State {
	st := p256State{subjects: p256CAs(c.cert)}
	st.deadline, _ = e.rules.Deadline(rules.ChromeP256Deadline)
	if len(st.subjects) == 0 {
		st.unknown = c.cert.Root == nil
		return st
	}
	at := c.cert.AssessedAt
	if at.IsZero() {
		st.unknown = true
		return st
	}
	st.days = calendarDays(at.UTC(), st.deadline.At())
	st.passed = !at.Before(st.deadline.At())
	return st
}

func chainKeys(ce *CertEvidence) []algo.Key {
	return append([]algo.Key{ce.Leaf}, ce.Intermediates...)
}

// insecure implements "insecure key" for the F grade (D-033).
func insecure(k algo.Key) bool {
	switch {
	case k.Weak:
		return true
	case k.Family == algo.FamilyRSA || k.Family == algo.FamilyDSA:
		return k.Bits > 0 && k.Bits < 2048
	case k.Family == algo.FamilyECDSA:
		return k.Bits > 0 && k.Bits < 224
	}
	return false
}

func reasonSuffix(k algo.Key) string {
	if k.WeakReason != "" {
		return " (" + k.WeakReason + ")"
	}
	return ""
}
