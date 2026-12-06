package report

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Comparison is the before-and-after report of two results (SPEC §9.6, plan §7.1): both
// headers, the grade and score change, category score changes, caps added and removed, and the
// findings in four groups (G44).
type Comparison struct {
	Title          string
	Generated      time.Time
	Paper          Paper
	Origin         string
	Before, After  ComparedSide
	ProfilesDiffer bool
	GradeChange    string // "B → A-" or "A (no change)"
	ScoreChange    string // "+6.5", "-3" or "0"
	Categories     []CategoryChange
	CapsAdded      []RuleRow
	CapsRemoved    []RuleRow
	// Findings, by (category, item). Fixed: not passing before, passing or gone after. New: not
	// passing after, passing or absent before. Changed: not passing in both, another status.
	// Unchanged: not passing in both, the same status. Findings that pass in both are left out.
	Fixed, New, Changed, Unchanged []FindingChange
	LeafChanged                    bool
}

// ComparedSide is one result's header in a comparison.
type ComparedSide struct {
	Label        string // "Before" or "After"
	Heading      string
	Profile      string
	ProfileID    string
	AssessedAsOf time.Time
	Grade        string
	Score        string
	LeafSHA256   string
	Section      Section
}

// CategoryChange is one category's score before and after.
type CategoryChange struct {
	Name, Before, After, Change string
}

// FindingChange is one finding's status before and after ("" when absent).
type FindingChange struct {
	Category string // in words
	Item     Text
	Before   string
	After    string
	Detail   Text
	// Remedy is what to do about a new finding (the "New" group only, Phase 3d).
	Remedy Text
	// The status codes, for page class names only (status chips); empty when absent.
	BeforeID string `json:"-"`
	AfterID  string `json:"-"`
}

// Compare builds the comparison of two single-result reports; before is the older one.
func Compare(before, after *Report, meta DocMeta) (*Comparison, error) {
	db, err := NewDoc(before, meta)
	if err != nil {
		return nil, err
	}
	da, err := NewDoc(after, meta)
	if err != nil {
		return nil, err
	}
	if len(db.Sections) != 1 || len(da.Sections) != 1 || len(before.Items) != 1 || len(after.Items) != 1 {
		return nil, errors.New("report: a comparison needs two reports with one result each")
	}
	rb, ra := before.Items[0].Result, after.Items[0].Result
	if rb == nil || ra == nil {
		return nil, errors.New("report: a comparison needs two graded results")
	}
	if meta.Paper == "" {
		meta.Paper = A4
	}
	c := &Comparison{Title: "QuantumSSL comparison report", Generated: meta.Generated.UTC(), Paper: meta.Paper, Origin: meta.Origin,
		Before: side("Before", db, rb), After: side("After", da, ra)}
	c.ProfilesDiffer = c.Before.ProfileID != c.After.ProfileID
	if rb.Grade == ra.Grade {
		c.GradeChange = ra.Grade + " (no change)"
	} else {
		c.GradeChange = rb.Grade + " → " + ra.Grade
	}
	c.ScoreChange = signed(int(ra.Score) - int(rb.Score))
	c.LeafChanged = c.Before.LeafSHA256 != c.After.LeafSHA256

	catB := map[string]rating.Category{}
	for _, x := range rb.Categories {
		catB[x.Name] = x
	}
	for _, x := range ra.Categories {
		b := catB[x.Name]
		c.Categories = append(c.Categories, CategoryChange{Name: Clean(rules.CategoryName(x.Name)), Before: b.Points(), After: x.Points(),
			Change: signed((x.Score - b.Score) * 100)})
	}

	capsB, capsA := capRows(db.Sections[0]), capRows(da.Sections[0])
	for id, r := range capsA {
		if _, ok := capsB[id]; !ok {
			c.CapsAdded = append(c.CapsAdded, r)
		}
	}
	for id, r := range capsB {
		if _, ok := capsA[id]; !ok {
			c.CapsRemoved = append(c.CapsRemoved, r)
		}
	}
	byID := func(a, b RuleRow) int { return strings.Compare(a.ID, b.ID) }
	slices.SortFunc(c.CapsAdded, byID)
	slices.SortFunc(c.CapsRemoved, byID)

	// The values either result quotes (both items' certificates, targets and names).
	cb, err := cleanReport(before)
	if err != nil {
		return nil, err
	}
	ca, err := cleanReport(after)
	if err != nil {
		return nil, err
	}
	q := newQuoter(append(itemQuoter(cb.Items[0]).values, itemQuoter(ca.Items[0]).values...)...)
	c.Fixed, c.New, c.Changed, c.Unchanged = diffFindings(q, rb.Findings, ra.Findings)
	return c, nil
}

func side(label string, d *Doc, r *rating.Result) ComparedSide {
	s := d.Sections[0]
	cs := ComparedSide{Label: label, Heading: s.Heading(), Profile: d.Profile, ProfileID: d.ProfileID,
		AssessedAsOf: d.AssessedAsOf, Grade: r.Grade, Score: r.Score.String(), Section: s}
	if len(s.Chain) > 0 {
		cs.LeafSHA256 = s.Chain[0].SHA256
	}
	return cs
}

// capRows are the caps and inspection hits that fired, by rule ID.
func capRows(s Section) map[string]RuleRow {
	out := map[string]RuleRow{}
	for _, r := range s.Rules {
		out[r.ID] = r
	}
	return out
}

// signed prints a difference in ten-thousandths of a point with its sign.
func signed(d int) string {
	switch {
	case d > 0:
		return "+" + rating.Score(d).String()
	case d < 0:
		return "-" + rating.Score(-d).String()
	}
	return "0"
}

type findingKey struct{ category, item string }

func diffFindings(q *quoter, before, after []rating.Finding) (fixed, added, changed, unchanged []FindingChange) {
	index := func(fs []rating.Finding) (map[findingKey]rating.Finding, []findingKey) {
		m := map[findingKey]rating.Finding{}
		var order []findingKey
		for _, f := range fs {
			k := findingKey{f.Category, f.Item}
			if _, ok := m[k]; !ok {
				order = append(order, k)
			}
			m[k] = f
		}
		return m, order
	}
	mb, ob := index(before)
	ma, oa := index(after)
	word := func(f rating.Finding, ok bool) string {
		if !ok {
			return ""
		}
		return StatusWord(f.Status)
	}
	row := func(k findingKey, b, a rating.Finding, okB, okA bool) FindingChange {
		detail := a.Detail
		if !okA {
			detail = b.Detail
		}
		fc := FindingChange{Category: Clean(rules.CategoryName(k.category)), Item: q.text(rules.ItemName(k.category, k.item)),
			Before: word(b, okB), After: word(a, okA), Detail: q.text(detail)}
		if okB {
			fc.BeforeID = Clean(string(b.Status))
		}
		if okA {
			fc.AfterID = Clean(string(a.Status))
		}
		return fc
	}
	for _, k := range ob {
		b := mb[k]
		a, okA := ma[k]
		switch {
		case b.Status == rules.Pass && (!okA || a.Status == rules.Pass):
		case b.Status != rules.Pass && (!okA || a.Status == rules.Pass):
			fixed = append(fixed, row(k, b, a, true, okA))
		case b.Status == rules.Pass: // passing before, not after
			added = append(added, newRow(row(k, b, a, true, true), a))
		case a.Status != b.Status:
			changed = append(changed, row(k, b, a, true, true))
		default:
			unchanged = append(unchanged, row(k, b, a, true, true))
		}
	}
	for _, k := range oa {
		if _, ok := mb[k]; ok {
			continue
		}
		if a := ma[k]; a.Status != rules.Pass {
			added = append(added, newRow(row(k, rating.Finding{}, a, false, true), a))
		}
	}
	return fixed, added, changed, unchanged
}

// newRow adds what to do to a new finding: it is one to act on (Phase 3d).
func newRow(fc FindingChange, after rating.Finding) FindingChange {
	fc.Remedy = remedyText(after.Remedy)
	return fc
}

// WriteComparisonHTML writes the comparison as an HTML report.
func WriteComparisonHTML(w io.Writer, c *Comparison) error {
	var b strings.Builder
	if err := htmlTemplates.ExecuteTemplate(&b, "compare.html", htmlData{Comparison: c, Footer: Footer, Head: htmlHead(c.Paper), Logo: logoHTML()}); err != nil {
		return err
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteComparisonMarkdown writes the comparison as Markdown.
func WriteComparisonMarkdown(w io.Writer, c *Comparison) error {
	b := bufio.NewWriter(w)
	p := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }
	p("# %s", md(c.Title))
	p("")
	p("> %s", md(Footer))
	p("")
	p("| | Before | After |")
	p("|---|---|---|")
	p("| Target | %s | %s |", mdCode(c.Before.Heading, true), mdCode(c.After.Heading, true))
	p("| Profile | %s | %s |", md(c.Before.Profile), md(c.After.Profile))
	p("| Assessed as of | %s | %s |", c.Before.AssessedAsOf.Format(time.RFC3339), c.After.AssessedAsOf.Format(time.RFC3339))
	p("| Grade | **%s** | **%s** |", md(c.Before.Grade), md(c.After.Grade))
	p("| Score | %s | %s |", md(c.Before.Score), md(c.After.Score))
	p("| Leaf certificate SHA-256 | %s | %s |", md(c.Before.LeafSHA256), md(c.After.LeafSHA256))
	p("")
	if c.ProfilesDiffer {
		p("The two results were graded with different profiles, so their grades used different rules.")
		p("")
	}
	p("Grade: %s. Score change: %s. Leaf certificate %s.", md(c.GradeChange), md(c.ScoreChange), map[bool]string{true: "changed", false: "unchanged"}[c.LeafChanged])
	p("")
	p("## Category scores")
	p("")
	p("| Category | Before | After | Change |")
	p("|---|---|---|---|")
	for _, x := range c.Categories {
		p("| %s | %s | %s | %s |", md(x.Name), md(x.Before), md(x.After), md(x.Change))
	}
	for _, g := range []struct {
		title string
		rows  []RuleRow
	}{{"Caps added", c.CapsAdded}, {"Caps removed", c.CapsRemoved}} {
		p("")
		p("## %s", g.title)
		p("")
		if len(g.rows) == 0 {
			p("None.")
			continue
		}
		p("| Rule | Effect | Reason | Source |")
		p("|---|---|---|---|")
		for _, r := range g.rows {
			p("| %s | %s | %s | %s |", md(r.ID), md(r.Effect), mt(r.Reason, true), md(r.Sources))
		}
	}
	for _, g := range c.FindingGroups() {
		p("")
		p("## Findings %s", strings.ToLower(g.Title))
		p("")
		if len(g.Rows) == 0 {
			p("None.")
			continue
		}
		if g.ShowRemedy {
			p("| Category | Item | Before | After | Detail | What to do |")
			p("|---|---|---|---|---|---|")
		} else {
			p("| Category | Item | Before | After | Detail |")
			p("|---|---|---|---|---|")
		}
		for _, f := range g.Rows {
			row := fmt.Sprintf("| %s | %s | %s | %s | %s |", md(f.Category), mt(f.Item, true), md(orNone(f.Before)), md(orNone(f.After)), mt(f.Detail, true))
			if g.ShowRemedy {
				row += " " + mt(f.Remedy, true) + " |"
			}
			p("%s", row)
		}
	}
	p("")
	p("---")
	p("")
	p("%s Generated %s.", md(Footer), c.Generated.Format(time.RFC3339))
	return b.Flush()
}

// FindingGroup is one of the four comparison groups.
type FindingGroup struct {
	Title string
	Rows  []FindingChange
	// ShowRemedy is set for the "New" group when its findings have remedies: they are the ones to
	// act on (Phase 3d); results graded before 3d have none.
	ShowRemedy bool
}

// FindingGroups are the four groups in report order (G44).
func (c *Comparison) FindingGroups() []FindingGroup {
	return []FindingGroup{{"Fixed", c.Fixed, false}, {"New", c.New, ChangesHaveRemedies(c.New)}, {"Changed", c.Changed, false}, {"Unchanged", c.Unchanged, false}}
}

func orNone(s string) string {
	if s == "" {
		return "absent"
	}
	return s
}
