package rating

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// summary builds the one-sentence grade summary (Phase 3d plan §6, approved as G68). It uses only
// phrases from rating.yaml, remedy actions from remedies.yaml and grade letters: never certificate
// or server text, A+ blocker strings or score numbers. The first rule that matches decides:
//
//  1. an inspection hit decided the grade (T, M, or F from inspection);
//  2. a set:F cap fired;
//  3. a cap lowered the grade;
//  4. A+;
//  5. grade A, not A+;
//  6. a cap fired without lowering the grade;
//  7. otherwise: the issue behind the weakest category.
func (e *Engine) summary(c *evalCtx, res *Result) string {
	s := e.cfg.Summary
	why, step := "", ""

	switch hit, ok := e.decidingHit(res); {
	case ok: // 1
		why, step = hit.lead, hit.do
		if res.IfTrustedGrade != res.Grade {
			why += " (" + res.IfTrustedGrade + " without this)"
		}
	default:
		cp, kind := e.leadingCap(c, res)
		switch {
		case kind == capForcesF: // 2
			why, step = "Fails because "+cp.phrase, cp.do
		case kind == capLowers: // 3
			why, step = "Held at "+res.Grade+" because "+cp.phrase, cp.do
		case res.APlus: // 4
			if res.Kind == "certificate" {
				return s.APlus.Certificate[c.p] + "."
			}
			return s.APlus.Endpoint[c.p] + "."
		case res.Grade == "A" && len(c.aplusFailed) > 0: // 5
			why = "Not A+ because " + s.Requirements[c.aplusFailed[0]][c.p]
			if f, ok := e.topFinding(res.Findings); ok {
				step = f.do
			}
		case kind == capFired: // 6
			why, step = "Graded on score: "+cp.phrase, cp.do
		default: // 7
			why = "Graded on score"
			if issue := e.issue(c, e.weakestFinding(res)); issue != "" {
				why += ": " + issue
			} else if f, ok := e.topFinding(res.Findings); ok {
				why += ": " + e.issue(c, &f)
			}
			if f, ok := e.topFinding(res.Findings); ok {
				step = f.do
			}
		}
	}
	if step == "" {
		return why + "."
	}
	return why + "; first, " + lowerFirst(step) + "."
}

// decidingHit returns the inspection hit that set the final grade: the first hit, in rating.yaml
// order, whose result is the grade (special_precedence already chose the grade).
func (e *Engine) decidingHit(res *Result) (InspectionHit, bool) {
	for _, h := range res.Inspection {
		if h.Result == res.Grade {
			return h, true
		}
	}
	return InspectionHit{}, false
}

type capKind int

const (
	capNone capKind = iota
	capFired
	capLowers
	capForcesF
)

// leadingCap returns the cap the summary is about and how it acted. A set:F cap comes first; then
// the first cap (rating.yaml order) whose grade is the capped grade when the score grade was
// better; otherwise the cap with the worst effect, then rating.yaml order.
func (e *Engine) leadingCap(c *evalCtx, res *Result) (AppliedCap, capKind) {
	if len(res.Caps) == 0 {
		return AppliedCap{}, capNone
	}
	for _, cp := range res.Caps {
		if _, force, _ := e.cfg.parseEffect(cp.Effect); force {
			return cp, capForcesF
		}
	}
	for _, cp := range res.Caps {
		g, _, _ := e.cfg.parseEffect(cp.Effect)
		if g == c.capped && e.rank(res.ScoreGrade) < e.rank(g) {
			return cp, capLowers
		}
	}
	best := res.Caps[0]
	for _, cp := range res.Caps[1:] {
		g, _, _ := e.cfg.parseEffect(cp.Effect)
		bg, _, _ := e.cfg.parseEffect(best.Effect)
		if e.rank(g) > e.rank(bg) {
			best = cp
		}
	}
	return best, capFired
}

// topFinding is the most important finding to act on: worst status first (status_severity), then
// the summary's category order, then the findings' order. Pass and Not applicable never count.
func (e *Engine) topFinding(fs []Finding) (Finding, bool) {
	order := e.cfg.Summary.CategoryOrder
	catRank := func(cat string) int {
		if i := slices.Index(order, cat); i >= 0 {
			return i
		}
		return len(order)
	}
	worse := func(a, b rules.Status) bool { return a != b && e.rules.Worst(a, b) == a }
	var top *Finding
	for i := range fs {
		f := &fs[i]
		if f.Status == rules.Pass || f.Status == rules.NotApplicable {
			continue
		}
		switch {
		case top == nil, worse(f.Status, top.Status):
			top = f
		case f.Status == top.Status && catRank(f.Category) < catRank(top.Category):
			top = f
		}
	}
	if top == nil {
		return Finding{}, false
	}
	return *top, true
}

// weakestFinding returns the finding behind the weakest category's lowest-scoring item. The
// weakest category loses the most weighted points (weight × (100 − score)); ties go to the
// category order of the result.
func (e *Engine) weakestFinding(res *Result) *Finding {
	var weakest *Category
	loss := -1
	for i := range res.Categories {
		cat := &res.Categories[i]
		if cat.Worst == nil {
			continue
		}
		if l := cat.Weight * (10000 - cat.Score); l > loss {
			weakest, loss = cat, l
		}
	}
	if weakest == nil {
		return nil
	}
	label := weakest.Worst.Label
	for i := range res.Findings {
		f := &res.Findings[i]
		switch {
		case weakest.Name == "protocol" && f.Category == "protocol",
			weakest.Name == "key_exchange" && f.Category == "key_exchange",
			weakest.Name == "cipher" && f.Category == "cipher":
			if f.Item == label {
				return f
			}
		case weakest.Name == "authentication" && f.Category == "leaf_key":
			if strings.HasPrefix(label, "leaf key ") {
				return f
			}
		case weakest.Name == "authentication" && f.Category == "signature":
			if label == "signature "+f.Item || strings.HasPrefix(label, "signature "+f.Item+" (signed by ") {
				return f
			}
		}
	}
	return nil
}

// issue words a finding for "Graded on score: …": the fixed phrase of a finding QuantumSSL builds
// itself, or the category's subject with the status phrase. It is "" for Pass, Not applicable and
// a nil finding.
func (e *Engine) issue(c *evalCtx, f *Finding) string {
	if f == nil || f.Status == rules.Pass || f.Status == rules.NotApplicable {
		return ""
	}
	s := e.cfg.Summary
	if phrase, ok := s.Issues[f.remedyID]; ok {
		return phrase
	}
	subject, phrase := s.Subjects[f.Category], s.StatusPhrases[f.Status][c.p]
	if subject == "" || phrase == "" {
		return ""
	}
	return subject + " " + phrase
}

func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	return string(unicode.ToLower(r)) + s[n:]
}
