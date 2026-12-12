package rating

import (
	"fmt"
	"slices"
	"strings"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// p256LeafNote is added to an ECDSA P-256 leaf-key finding in both profiles; no score change
// (rating guide §2.2, D-152). Apple's advice is addressed to CAs, not to site owners.
const p256LeafNote = "Chrome and Microsoft urge moving server keys off ECDSA P-256, and Apple urges CAs to stop issuing such certificates now. These keys are not blocked yet, but Chrome says restrictions may follow later, possibly with little notice (no score change)."

// windowsP256RootNote is added to the root-of-trust finding of a public chain with a P-256 root. It
// is conditional, because a root in the Chrome Root Store need not be in Microsoft's program (D-152).
const windowsP256RootNote = "If this root is in the Microsoft Trusted Root Program, Windows stops trusting it on 23 February 2027."

const burnedInRootNote = "From 2027 no new NSS product should have a burned-in root of trust that relies on a non-quantum-resistant primitive (CNSA 2.0 FAQ p.24)."

// finding builds one finding. Every finding that is not Pass gets the remedy its classification
// names, worded for the key position (leaf, CA, root) where that matters (Phase 3d).
func (e *Engine) finding(c *evalCtx, action int, category, item string, cl rules.Classification, pos rules.Position) Finding {
	detail := cl.Note
	if cl.Status == rules.Interim && !cl.NoteIsFinal { // a profile note replaces the Interim note (G65)
		detail = joinSentences(detail, e.rules.InterimNote(c.p))
	}
	f := Finding{Action: action, Category: category, Item: item, Status: cl.Status, Detail: detail, Sources: e.sourceTexts(cl.Sources)}
	if cl.Status != rules.Pass {
		f.remedyID = cl.Remedy
		f.Remedy, f.do = e.remedy(cl.Remedy, pos, cl.Name)
	}
	return f
}

func joinSentences(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return strings.TrimRight(a, ".") + ". " + b
}

// findings classifies every observed item with rules.yaml (SPEC §5 statuses).
func (e *Engine) findings(c *evalCtx, kind string) []Finding {
	r, p := e.rules, c.p
	var out []Finding
	if ep := c.endpoint; ep != nil {
		for _, id := range ep.Protocols {
			out = append(out, e.finding(c, 2, "protocol", id, r.Protocol(id, p), rules.PosLeaf))
		}
		for _, k := range ep.KeyExchanges {
			out = append(out, e.finding(c, 5, "key_exchange", k.String(), r.KeyExchange(k, p), rules.PosLeaf))
		}
		for _, ci := range ep.Ciphers {
			out = append(out, e.finding(c, 2, "cipher", ci, r.Cipher(ci, p), rules.PosLeaf))
		}
		ed := rules.Classification{Sources: []string{"CNSA-TLS"}}
		switch ep.EarlyData {
		case algo.Yes:
			ed.Status, ed.Note, ed.Remedy = rules.Weak, "Server offers 0-RTT (early_data); the CNSA 2.0 TLS profile forbids it", rules.RemedyEarlyDataOff
		case algo.No:
			ed.Status, ed.Note = rules.Pass, "No 0-RTT (early_data) offered"
		default:
			ed.Status, ed.Note, ed.Remedy = rules.Unknown, "Could not determine whether the server offers 0-RTT (early_data)", rules.RemedyEarlyDataCheck
		}
		out = append(out, e.finding(c, 2, "early_data", "0-RTT", ed, rules.PosLeaf))
	}

	ce := c.cert
	leaf := e.finding(c, 4, "leaf_key", ce.Leaf.String()+" ("+ce.LeafSubject+")", r.Key(ce.Leaf, p, rules.ContextPKI), rules.PosLeaf)
	if isP256(ce.Leaf) && !ce.LeafIsCA {
		leaf.Detail = joinSentences(leaf.Detail, p256LeafNote)
		leaf.Sources = append(leaf.Sources, e.sourceTexts([]string{"CHROME-P256", "EDGE-P256", "APPLE-P256"})...)
	}
	out = append(out, leaf)
	for _, k := range ce.Intermediates {
		out = append(out, e.finding(c, 4, "intermediate_key", k.String(), r.Key(k, p, rules.ContextPKI), rules.PosCA))
	}
	if subs := p256CAs(ce); len(subs) > 0 {
		note := e.p256Note(c)
		remedy := rules.RemedyP256CAPublic
		sources := []string{"CHROME-P256", "EDGE-P256", "APPLE-P256", "MOZILLA-PQ"}
		if ce.AnchorKind == AnchorPrivate {
			sources = sources[:3] // its note does not speak of Firefox
			remedy = map[Profile]string{CNSA2: rules.RemedyP256CAPrivateCNSA2, NIST: rules.RemedyP256CAPrivateNIST}[p]
		}
		for _, s := range subs {
			out = append(out, e.finding(c, 4, "browser_trust", "ECDSA P-256 CA key: "+s,
				rules.Classification{Status: rules.Weak, Note: note, Sources: sources, Remedy: remedy}, rules.PosCA))
		}
	}
	for i, s := range ce.Signatures {
		f := e.finding(c, 4, "signature", s.Signature.Name+" on "+s.Subject, r.Signature(s.Signature, p, rules.ContextPKI), rules.PosCA)
		f.position = rules.PosCA
		if i == 0 && !ce.LeafIsCA { // the first signature is the one on the leaf
			f.position = rules.PosLeaf
		}
		if s.SignerKey != nil {
			f.key = s.SignerKey.String()
		}
		out = append(out, f)
	}

	if ce.Root == nil {
		// The fix moved to the remedy (G63).
		out = append(out, e.finding(c, 3, "root_key", "root of trust",
			rules.Classification{Status: rules.Unknown, Note: "The root of trust is not known", Remedy: rules.RemedyRootUnknown}, rules.PosRoot))
	} else {
		cl := r.Key(*ce.Root, p, rules.ContextPKI)
		cl.Sources = append(slices.Clone(cl.Sources), "ADV-3")
		if cl.Status != rules.Pass && p == rules.CNSA2 {
			cl.Note = joinSentences(cl.Note, burnedInRootNote)
		}
		if isP256(*ce.Root) && ce.AnchorKind != AnchorPrivate {
			cl.Note = joinSentences(cl.Note, windowsP256RootNote)
			cl.Sources = append(cl.Sources, "MS-ROOTS-P256")
		}
		f := e.finding(c, 3, "root_key", ce.Root.String()+" ("+ce.RootSubject+")", cl, rules.PosRoot)
		f.key, f.position = ce.Root.String(), rules.PosRoot
		out = append(out, f)
	}

	trust := rules.Classification{Sources: []string{"PRG-2.1"}}
	switch ce.Trust {
	case Trusted:
		trust.Status, trust.Note = rules.Pass, "Chain validates to "+ce.TrustAnchor
	case Untrusted:
		trust.Status, trust.Note, trust.Remedy = rules.Weak, "Chain does not validate: "+ce.TrustDetail, rules.RemedyTrustUntrusted
	case Unverifiable:
		trust.Status, trust.Note, trust.Remedy = rules.Unknown, "Trust could not be determined: "+ce.TrustDetail, rules.RemedyTrustUnverifiable
	default:
		trust.Status, trust.Note, trust.Remedy = rules.Unknown, "Trust could not be determined: "+ce.TrustDetail, rules.RemedyTrustIssuerMissing
	}
	out = append(out, e.finding(c, 4, "trust", "certificate chain", trust, rules.PosLeaf))

	rev := rules.Classification{Sources: []string{"CNSA-TLS"}}
	if ce.HasRevocationURL {
		rev.Status, rev.Note = rules.Pass, "Leaf certificate carries a CRL distribution point or OCSP URL"
	} else {
		rev.Status, rev.Note, rev.Remedy = rules.Weak, "Leaf certificate has no CRL distribution point and no OCSP URL (CNSA 2.0 TLS profile §11)", rules.RemedyRevocationURL
		if kind == "certificate" {
			rev.Note += "; reported only, not a cap for certificate uploads (QuantumSSL rating guide §5)"
		}
	}
	out = append(out, e.finding(c, 4, "revocation_info", "revocation information", rev, rules.PosLeaf))
	return out
}

// p256Note explains R15 for the browser_trust finding (rating guide R15, DECISIONS D-083).
func (e *Engine) p256Note(c *evalCtx) string {
	st := e.chromeP256(c)
	d := st.deadline
	// What to do is the finding's remedy (G63); the note says what happens.
	if c.cert.AnchorKind == AnchorPrivate {
		// A root that Chrome lacks can still be in Microsoft's or Apple's program (F-011).
		return "This chain ends at a trust anchor that is not in the Chrome Root Store, so it is treated as private and no grade cap applies. " +
			"Chrome and Apple block only CAs in their own root programmes from " + d.Display + "; Microsoft does not say whether Edge spares private CAs."
	}
	var n string
	switch {
	case c.cert.AssessedAt.IsZero():
		n = "Chrome, Edge and Apple block publicly trusted chains that rely on an ECDSA P-256 CA key from " + d.Display + " (assessment date unknown)."
	case st.passed:
		n = "Chrome, Edge and Apple have blocked publicly trusted chains that rely on an ECDSA P-256 CA key since " + d.Display + ": users of Chrome and Edge see a full-page warning."
	default:
		n = fmt.Sprintf("Chrome, Edge and Apple block publicly trusted chains that rely on an ECDSA P-256 CA key from %s (%s left; Chrome says the date may move earlier).", d.Display, Days(st.days))
	}
	n += " Firefox has announced no date."
	if c.cert.AnchorKind != AnchorPublic {
		n += " The trust anchor is not known, so the chain is treated as public."
	}
	return n
}

// checklist builds the six advisory actions (rating guide §6).
func (e *Engine) checklist(res *Result) []ChecklistItem {
	r := e.rules
	items := make([]ChecklistItem, 0, len(e.cfg.Checklist.Actions))
	statusOf := map[int]rules.Status{}
	for _, a := range e.cfg.Checklist.Actions {
		it := ChecklistItem{Action: a.N, Title: a.Title, Sources: e.sourceTexts(a.Source)}
		switch {
		case a.Derive == "inventory":
			it.Status, it.Evidence = e.inventory(res.Findings)
		case a.Derive == "mitigation":
			var parts mitigationParts
			it.Status, it.Evidence, it.POAM, parts = e.mitigation(res, statusOf)
			it.Affected, it.Path, it.Interim = parts.affected, parts.path, parts.interim
		case a.EndpointOnly && res.Kind != "endpoint":
			it.Status = rules.NotApplicable
			it.Evidence = []string{"Not applicable to a certificate upload"}
		default:
			var sts []rules.Status
			for _, f := range res.Findings {
				if slices.Contains(a.Categories, f.Category) {
					sts = append(sts, f.Status)
					it.Evidence = append(it.Evidence, rules.ItemName(f.Category, f.Item)+": "+f.Status.Word())
				}
			}
			it.Status = r.Worst(sts...)
		}
		statusOf[a.N] = it.Status
		items = append(items, it)
	}
	return items
}

func (e *Engine) inventory(fs []Finding) (rules.Status, []string) {
	counts := map[string]int{}
	var order []string
	unknown := false
	for _, f := range fs {
		if counts[f.Category] == 0 {
			order = append(order, f.Category)
		}
		counts[f.Category]++
		if f.Status == rules.Unknown {
			unknown = true
		}
	}
	ev := make([]string, 0, len(order))
	for _, cat := range order {
		ev = append(ev, rules.CategoryName(cat)+": "+items(counts[cat]))
	}
	if unknown {
		return rules.Unknown, append(ev, "Some items could not be classified (Unknown)")
	}
	return rules.Pass, ev
}

func (e *Engine) mitigation(res *Result, statusOf map[int]rules.Status) (rules.Status, []string, string, mitigationParts) {
	r := e.rules
	var sts []rules.Status
	for n := 2; n <= 5; n++ {
		sts = append(sts, statusOf[n])
	}
	worst := r.Worst(sts...)
	var affected []string
	for _, f := range res.Findings {
		if f.Status == rules.Weak || f.Status == rules.Interim || f.Status == rules.PQCNonProfile {
			affected = append(affected, rules.ItemName(f.Category, f.Item)+" ("+f.Status.Word()+")")
		}
	}
	var status rules.Status
	switch worst {
	case rules.Weak:
		status = rules.Weak
	case rules.Interim, rules.PQCNonProfile:
		status = rules.Interim
	case rules.Unknown:
		status = rules.Unknown
	default:
		return rules.Pass, []string{"No mitigation needed"}, "", mitigationParts{}
	}
	ev := []string{"Mitigation needed: yes"}
	// The path's lines come from remedies.yaml, worded per profile (G64).
	var path []string
	if hasCategory(res.Findings, "key_exchange", "protocol", "cipher") {
		path = append(path, r.PlanText("tls", res.Profile))
	}
	if hasCategory(res.Findings, "leaf_key", "intermediate_key", "signature", "root_key") {
		path = append(path, r.PlanText("pki", res.Profile))
	}
	if slices.ContainsFunc(res.Findings, func(f Finding) bool { return f.Status == rules.Unknown }) {
		path = append(path, r.PlanText("unknown", res.Profile))
	}
	interim := r.PlanText("interim", res.Profile)
	poam := "POA&M: affected algorithm(s): " + strings.Join(affected, "; ") +
		". Proposed path: " + strings.Join(path, "; ") + ". Interim option: " + interim
	return status, ev, poam, mitigationParts{affected: affected, path: path, interim: interim}
}

// mitigationParts are the POA&M's parts, kept as lists for the portal (D-119).
type mitigationParts struct {
	affected, path []string
	interim        string
}

// items is a count of items in words: "1 item", "3 items".
func items(n int) string {
	if n == 1 {
		return "1 item"
	}
	return fmt.Sprintf("%d items", n)
}

func hasCategory(fs []Finding, cats ...string) bool {
	for _, f := range fs {
		if slices.Contains(cats, f.Category) && (f.Status == rules.Weak || f.Status == rules.Interim || f.Status == rules.PQCNonProfile) {
			return true
		}
	}
	return false
}
