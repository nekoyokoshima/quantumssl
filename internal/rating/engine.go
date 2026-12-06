// Package rating implements spec/pqc-rating-guide.md: category scores, the combined score and
// letter grade, the caps and A+ rule, certificate inspection, the certificate-only grade, the
// SSL Labs baseline grade and the six-action advisory checklist. All tables are data in
// rating.yaml; this package holds the method and the named predicates the data refers to.
package rating

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Engine rates endpoints and certificates. It is safe for concurrent use.
type Engine struct {
	cfg   *Config
	rules *rules.Rules
}

var defaultEngine = sync.OnceValues(func() (*Engine, error) {
	cfg, err := ParseConfig(embedded)
	if err != nil {
		return nil, err
	}
	r, err := rules.Load()
	if err != nil {
		return nil, err
	}
	if err := cfg.CheckRemedies(r); err != nil {
		return nil, err
	}
	return NewEngine(cfg, r), nil
})

// Default returns the engine built from the embedded rating.yaml and rules.yaml.
func Default() (*Engine, error) { return defaultEngine() }

// NewEngine builds an engine from an explicit configuration and rule set.
func NewEngine(cfg *Config, r *rules.Rules) *Engine { return &Engine{cfg: cfg, rules: r} }

// Config returns the engine's rating configuration (read-only).
func (e *Engine) Config() *Config { return e.cfg }

// Rules returns the engine's rule set (read-only).
func (e *Engine) Rules() *rules.Rules { return e.rules }

func lookup(rows []Row, f facts) (Row, bool) {
	for _, r := range rows {
		if r.Match.matches(f) {
			return r, true
		}
	}
	return Row{}, false
}

func protocolFacts(id string) facts { return facts{protocol: id} }

func kexFacts(k algo.KeyExchange) facts {
	return facts{group: k.Group, kind: k.Kind, bits: k.Bits, weak: k.Kind == algo.KexWeakKey}
}

func keyFacts(k algo.Key) facts {
	return facts{family: string(k.Family), param: k.Param, curve: k.Curve, bits: k.Bits, weak: k.Weak}
}

func sigFacts(s algo.Signature) facts {
	return facts{family: string(s.Family), param: s.Param, hash: s.Hash}
}

func cipherFacts(id string) facts { return facts{cipher: id} }

// ProtocolScore returns the rating guide §3.2 score for a protocol.
func (e *Engine) ProtocolScore(p Profile, id string) (int, bool) {
	r, ok := lookup(e.cfg.Protocol.Rows, protocolFacts(id))
	return r.Score[p], ok
}

// KeyExchangeScore returns the rating guide §3.3 score for one accepted key exchange.
func (e *Engine) KeyExchangeScore(p Profile, k algo.KeyExchange) (int, bool) {
	r, ok := lookup(e.cfg.KeyExchange.Rows, kexFacts(k))
	return r.Score[p], ok
}

// GroupScore is KeyExchangeScore for a named group.
func (e *Engine) GroupScore(p Profile, group string) (int, bool) {
	return e.KeyExchangeScore(p, algo.KeyExchange{Kind: algo.KexGroup, Group: group})
}

// KeyScore returns the rating guide §3.4 score for a public key.
func (e *Engine) KeyScore(p Profile, k algo.Key) (int, bool) {
	r, ok := lookup(e.cfg.Authentication.KeyRows, keyFacts(k))
	return r.Score[p], ok
}

// SignatureScore returns the rating guide §3.4 score for a signature. When the signer's key is
// known and signature_includes_signer_key is set, an RSA or ECDSA signature scores no higher
// than that key (D-035).
func (e *Engine) SignatureScore(p Profile, s algo.Signature, signer *algo.Key) (int, bool) {
	r, ok := lookup(e.cfg.Authentication.SignatureRows, sigFacts(s))
	if !ok {
		return 0, false
	}
	score := r.Score[p]
	if e.cfg.Authentication.SignatureIncludesSignerKey && signer != nil &&
		(s.Family == algo.FamilyRSA || s.Family == algo.FamilyECDSA) {
		if ks, ok := e.KeyScore(p, *signer); ok && ks < score {
			score = ks
		}
	}
	return score, true
}

// CipherScore returns the rating guide §3.5 score for a cipher.
func (e *Engine) CipherScore(p Profile, id string) (int, bool) {
	r, ok := lookup(e.cfg.Cipher.Rows, cipherFacts(id))
	return r.Score[p], ok
}

// evalCtx carries one rating's inputs and intermediate results to the predicates.
type evalCtx struct {
	e        *Engine
	p        Profile
	endpoint *Endpoint
	cert     *CertEvidence

	kexScores  []int // parallel to endpoint.KeyExchanges; -1 when unscored
	leafScore  int   // -1 when unscored
	sigScores  []int // parallel to cert.Signatures; -1 when unscored
	unknowns   []string
	scoreGrade string
	capped     string
	capsFired  []string
	blocked    []string // A+ blockers from UNKNOWN checks
	// aplusFailed are the A+ requirements that failed, in rating.yaml order (grade summary).
	aplusFailed []string
}

func (c *evalCtx) unknown(format string, a ...any) {
	c.unknowns = append(c.unknowns, fmt.Sprintf(format, a...))
}

// category scores items with best-plus-worst-over-2 and returns a Category (score in hundredths).
func (c *evalCtx) bestWorst(name string, weight int, method string, items []Item) Category {
	cat := Category{Name: name, Weight: weight, Method: method, Items: items}
	if len(items) == 0 {
		c.unknown("%s could not be assessed", name)
		return cat
	}
	best, worst := items[0], items[0]
	for _, it := range items[1:] {
		if it.Score > best.Score {
			best = it
		}
		if it.Score < worst.Score {
			worst = it
		}
	}
	cat.Best, cat.Worst = &best, &worst
	cat.Score = (best.Score + worst.Score) * 50
	return cat
}

func (e *Engine) sourceTexts(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if t, ok := e.cfg.Sources[k]; ok {
			out = append(out, t)
		} else {
			out = append(out, e.rules.SourceText(k))
		}
	}
	return out
}

func (c *evalCtx) protocolCategory() Category {
	var items []Item
	for _, id := range c.endpoint.Protocols {
		r, ok := lookup(c.e.cfg.Protocol.Rows, protocolFacts(id))
		if !ok {
			c.unknown("protocol %s is not recognised", id)
			continue
		}
		items = append(items, Item{Label: id, Score: r.Score[c.p], Sources: c.e.sourceTexts(r.Source)})
	}
	return c.bestWorst("protocol", c.e.cfg.Weights.Protocol, c.e.cfg.Protocol.Method, items)
}

func (c *evalCtx) kexCategory() Category {
	var items []Item
	c.kexScores = make([]int, len(c.endpoint.KeyExchanges))
	for i, k := range c.endpoint.KeyExchanges {
		r, ok := lookup(c.e.cfg.KeyExchange.Rows, kexFacts(k))
		if !ok {
			c.kexScores[i] = -1
			c.unknown("key exchange %s is not recognised", k)
			continue
		}
		c.kexScores[i] = r.Score[c.p]
		items = append(items, Item{Label: k.String(), Score: r.Score[c.p], Sources: c.e.sourceTexts(r.Source)})
	}
	return c.bestWorst("key_exchange", c.e.cfg.Weights.KeyExchange, c.e.cfg.KeyExchange.Method, items)
}

func (c *evalCtx) cipherCategory() Category {
	var items []Item
	for _, id := range c.endpoint.Ciphers {
		r, ok := lookup(c.e.cfg.Cipher.Rows, cipherFacts(id))
		if !ok {
			c.unknown("cipher %s is not recognised", id)
			continue
		}
		items = append(items, Item{Label: id, Score: r.Score[c.p], Sources: c.e.sourceTexts(r.Source)})
	}
	return c.bestWorst("cipher", c.e.cfg.Weights.Cipher, c.e.cfg.Cipher.Method, items)
}

// authCategory implements rating guide §3.4: min(leaf key, weakest chain signature).
func (c *evalCtx) authCategory(weight int) Category {
	cert := c.cert
	cat := Category{Name: "authentication", Weight: weight, Method: c.e.cfg.Authentication.Method}
	c.leafScore = -1
	if r, ok := lookup(c.e.cfg.Authentication.KeyRows, keyFacts(cert.Leaf)); ok {
		c.leafScore = r.Score[c.p]
		cat.Items = append(cat.Items, Item{Label: "leaf key " + cert.Leaf.String(), Score: c.leafScore, Sources: c.e.sourceTexts(r.Source)})
	} else {
		c.unknown("leaf key %s is not recognised", cert.Leaf)
	}
	c.sigScores = make([]int, len(cert.Signatures))
	for i, s := range cert.Signatures {
		score, ok := c.e.SignatureScore(c.p, s.Signature, s.SignerKey)
		if !ok {
			c.sigScores[i] = -1
			c.unknown("signature %s on %s is not recognised", s.Signature.Name, s.Subject)
			continue
		}
		c.sigScores[i] = score
		r, _ := lookup(c.e.cfg.Authentication.SignatureRows, sigFacts(s.Signature))
		label := "signature " + s.Signature.Name + " on " + s.Subject
		if s.SignerKey != nil {
			label += " (signed by " + s.SignerKey.String() + ")"
		}
		cat.Items = append(cat.Items, Item{Label: label, Score: score, Sources: c.e.sourceTexts(r.Source)})
	}
	if len(cat.Items) == 0 {
		c.unknown("authentication could not be assessed")
		return cat
	}
	worst := cat.Items[0]
	for _, it := range cat.Items[1:] {
		if it.Score < worst.Score {
			worst = it
		}
	}
	cat.Worst = &worst
	cat.Score = worst.Score * 100
	return cat
}

// letter converts a score to a Table 1 grade.
func (e *Engine) letter(s Score) string {
	for _, t := range e.cfg.Grades.Thresholds {
		if s >= FromPoints(t.Min) {
			return t.Grade
		}
	}
	return "F"
}

func (e *Engine) rank(g string) int { return slices.Index(e.cfg.Grades.Order, g) }

// lower returns the worse of two grades.
func (e *Engine) lower(a, b string) string {
	if e.rank(b) > e.rank(a) {
		return b
	}
	return a
}

func combine(cats []Category) Score {
	total := 0
	for _, c := range cats {
		if c.Score == 0 {
			return 0 // a zero in any category makes the overall score zero (rating guide §1)
		}
		total += c.Weight * c.Score
	}
	return Score(total)
}

// ErrNoData is returned when an endpoint has no protocols, key exchanges or ciphers.
var ErrNoData = errors.New("rating: endpoint needs at least one protocol, key exchange and cipher")

// RateEndpoint grades a TLS endpoint.
func (e *Engine) RateEndpoint(ep Endpoint, p Profile) (*Result, error) {
	if len(ep.Protocols) == 0 || len(ep.KeyExchanges) == 0 || len(ep.Ciphers) == 0 {
		return nil, ErrNoData
	}
	if !slices.Contains(rules.Profiles, p) {
		return nil, fmt.Errorf("rating: unknown profile %q", p)
	}
	c := &evalCtx{e: e, p: p, endpoint: &ep, cert: &ep.Cert}
	cats := []Category{c.protocolCategory(), c.kexCategory(), c.authCategory(e.cfg.Weights.Authentication), c.cipherCategory()}
	res := e.newResult("endpoint", p)
	res.Categories = cats
	res.Score = combine(cats)
	e.finish(c, res, e.cfg.APlus.Requires, func(r CapRule) bool { return true })
	res.Baseline = e.baseline(&ep)
	return res, nil
}

// RateCertificate grades uploaded certificates (rating guide §5).
func (e *Engine) RateCertificate(ce CertEvidence, p Profile) (*Result, error) {
	if !slices.Contains(rules.Profiles, p) {
		return nil, fmt.Errorf("rating: unknown profile %q", p)
	}
	c := &evalCtx{e: e, p: p, cert: &ce}
	cat := c.authCategory(100)
	res := e.newResult("certificate", p)
	res.Categories = []Category{cat}
	res.Score = combine(res.Categories)
	e.finish(c, res, e.cfg.CertOnly.APlus.Requires, func(r CapRule) bool { return slices.Contains(e.cfg.CertOnly.Caps, r.ID) })
	if ce.LeafIsCA {
		res.Notes = append(res.Notes, "The uploaded certificate is a CA certificate: it is also assessed against the root-of-trust rules (advisory §3).")
	}
	return res, nil
}

func (e *Engine) newResult(kind string, p Profile) *Result {
	return &Result{Kind: kind, Profile: p, RatingVersion: e.cfg.Version, RulesVersion: e.rules.Version}
}

// finish applies caps, A+, certificate inspection, notes, findings and the checklist.
func (e *Engine) finish(c *evalCtx, res *Result, aplusReq []string, capInScope func(CapRule) bool) {
	res.ScoreGrade = e.letter(res.Score)
	c.scoreGrade = res.ScoreGrade
	grade := res.ScoreGrade
	for _, rule := range e.cfg.Caps {
		if !capInScope(rule) {
			continue
		}
		name, reason := rule.Predicate, rule.Reason
		if o, ok := rule.ProfileOverrides[c.p]; ok {
			if o.Predicate != "" {
				name = o.Predicate
			}
			if o.Reason != "" {
				reason = o.Reason
			}
		}
		pr := predicates[name](c)
		if pr.unknown {
			// The notes say it with the cap's summary phrase: "Not assessed: whether the server
			// offers 0-RTT (early data)." (owner's checkpoint review, decision 3).
			c.blocked = append(c.blocked, "whether "+rule.summaryPhrase(c.p))
			continue
		}
		if !pr.fires {
			continue
		}
		g, _, _ := e.cfg.parseEffect(rule.Effect)
		grade = e.lower(grade, g)
		c.capsFired = append(c.capsFired, rule.ID)
		ac := AppliedCap{ID: rule.ID, Effect: rule.Effect, Reason: reason, Sources: e.sourceTexts(rule.Source), Evidence: pr.evidence}
		ac.Remedy, ac.do = e.remedy(rule.Remedy[c.p], rules.PosLeaf, "")
		ac.phrase = rule.summaryPhrase(c.p)
		res.Caps = append(res.Caps, ac)
	}
	c.capped = grade
	if grade == "A" {
		res.APlus = true
		// The A+ line names each failed requirement with its fixed phrase (G68); the details of
		// checks that could not be determined go to the notes below.
		for _, req := range aplusReq {
			if ok, _ := requirements[req](c); !ok {
				res.APlus = false
				c.aplusFailed = append(c.aplusFailed, req)
				res.APlusBlockers = append(res.APlusBlockers, e.cfg.Summary.Requirements[req][c.p])
			}
		}
		if res.APlus {
			grade = "A+"
		}
	}
	res.IfTrustedGrade = grade

	// Certificate inspection (rating guide §2.1): F beats T beats M (D-031).
	res.Inspection = e.inspect(c, nil)
	for i := range res.Inspection {
		h := &res.Inspection[i]
		for _, r := range e.cfg.CertInspection {
			if r.ID == h.ID {
				h.Remedy, h.do = e.remedy(r.Remedy[c.p], rules.PosLeaf, "")
				h.lead = r.Summary
			}
		}
	}
	res.Grade = e.special(res.Inspection, grade)

	switch c.cert.Trust {
	case IssuerMissing:
		res.Notes = append(res.Notes, e.cfg.CertOnly.LeafOnlyMessage)
	case Unverifiable:
		res.Notes = append(res.Notes, "Trust could not be determined: "+c.cert.TrustDetail)
	}
	for _, u := range append(slices.Clone(c.unknowns), c.blocked...) {
		res.Notes = append(res.Notes, "Not assessed: "+u+".")
	}
	if c.cert.AnchorKind == AnchorPrivate && len(p256CAs(c.cert)) > 0 {
		// A note, not a warning: no cap applies (owner's first-look review, 6 December 2026).
		res.Notes = append(res.Notes, "Note: an ECDSA P-256 CA key is in this chain. Chrome's distrust (R15) covers only chains to Chrome Root Store roots, and this chain ends at a private trust anchor, so no grade cap applies. Other clients may follow.")
	}
	res.Findings = e.findings(c, res.Kind)
	res.Deadlines = e.attachDeadlines(c, res)
	res.Checklist = e.checklist(res)
	res.Summary = e.summary(c, res)
}

// remedy resolves a remedies.yaml entry for a position, filling {name}, with its sources as
// citations. It returns nil for an empty or unknown ID.
func (e *Engine) remedy(id string, pos rules.Position, name string) (*Remedy, string) {
	r, ok := e.rules.Remedy(id, pos, name)
	if !ok {
		return nil, ""
	}
	return &Remedy{Text: r.Text, Sources: e.sourceTexts(r.Sources)}, r.Do
}

func (e *Engine) inspect(c *evalCtx, exclude []string) []InspectionHit {
	var hits []InspectionHit
	for _, r := range e.cfg.CertInspection {
		if slices.Contains(exclude, r.ID) {
			continue
		}
		if pr := predicates[r.Predicate](c); pr.fires {
			hits = append(hits, InspectionHit{ID: r.ID, Result: r.Result, Reason: r.Reason, Sources: e.sourceTexts(r.Source), Evidence: pr.evidence})
		}
	}
	return hits
}

// special returns the special grade from inspection hits, by precedence, or the given grade.
func (e *Engine) special(hits []InspectionHit, grade string) string {
	for _, g := range e.cfg.Grades.SpecialPrecedence {
		for _, h := range hits {
			if h.Result == g {
				return g
			}
		}
	}
	return grade
}
