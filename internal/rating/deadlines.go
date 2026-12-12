package rating

import (
	"fmt"
	"slices"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// DeadlineView is a policy deadline that applies to at least one finding of a result
// (SPEC §9.6 item 6). Days counts calendar days (UTC) from the assessment date.
type DeadlineView struct {
	ID        string   `json:"id"`
	Date      string   `json:"date"`
	Display   string   `json:"display"`
	Authority string   `json:"authority"`
	Title     string   `json:"title"`
	Note      string   `json:"note,omitempty"`
	Sources   []string `json:"sources"`
	// Passed is true when the assessment time is on or after the deadline.
	Passed bool `json:"passed"`
	// Days is the number of calendar days from the assessment date to the deadline's date
	// (negative once it has passed). Omitted when the assessment time is unknown.
	Days *int `json:"days,omitempty"`
}

// Relative describes the deadline relative to the assessment date, e.g. "in 101 days".
func (d DeadlineView) Relative() string {
	switch {
	case d.Days == nil:
		return "assessment date unknown"
	case d.Passed && *d.Days == 0:
		return "today"
	case d.Passed:
		return "passed " + Span(-*d.Days) + " ago"
	case *d.Days == 0:
		return "later today"
	}
	return "in " + Span(*d.Days)
}

// Span is a distance in days as reports show it (owner's review of the G43 goldens): days under
// one year ("27 days"), then whole years of 365 days ("4 years"). The exact date is always
// printed before it.
func Span(days int) string {
	if days < 0 {
		days = -days
	}
	if days < 365 {
		return Days(days)
	}
	if y := days / 365; y > 1 {
		return fmt.Sprintf("%d years", y)
	}
	return "1 year"
}

// calendarDays counts whole UTC calendar days from a to b.
func calendarDays(a, b time.Time) int {
	da := time.Date(a.Year(), a.Month(), a.Day(), 0, 0, 0, 0, time.UTC)
	db := time.Date(b.Year(), b.Month(), b.Day(), 0, 0, 0, 0, time.UTC)
	return int(db.Sub(da).Hours() / 24)
}

func (e *Engine) deadlineView(d rules.Deadline, at time.Time) DeadlineView {
	v := DeadlineView{
		ID: d.ID, Date: d.At().Format(time.RFC3339), Display: d.Display, Authority: d.Authority,
		Title: d.Title, Note: d.Note, Sources: e.sourceTexts(d.Source),
	}
	if !at.IsZero() {
		at = at.UTC()
		n := calendarDays(at, d.At())
		v.Days, v.Passed = &n, !at.Before(d.At())
	}
	return v
}

// attachDeadlines marks each finding with the deadlines that apply to it and returns those
// deadlines in date order.
func (e *Engine) attachDeadlines(c *evalCtx, res *Result) []DeadlineView {
	used := map[string]bool{}
	all := e.rules.Deadlines()
	for i := range res.Findings {
		f := &res.Findings[i]
		facts := rules.FindingFacts{Profile: c.p, Category: f.Category, Status: f.Status, Item: f.Item, Key: f.key, Position: f.position, CapsFired: c.capsFired}
		for _, d := range all {
			if d.Applies(facts) {
				f.Deadlines = append(f.Deadlines, d.ID)
				used[d.ID] = true
			}
		}
	}
	var out []DeadlineView
	for _, d := range all {
		if used[d.ID] {
			out = append(out, e.deadlineView(d, c.cert.AssessedAt))
		}
	}
	slices.SortStableFunc(out, func(a, b DeadlineView) int {
		switch {
		case a.Date < b.Date:
			return -1
		case a.Date > b.Date:
			return 1
		}
		return 0
	})
	return out
}

// NextDeadline returns the first deadline of a finding that has not passed, or the last one if
// all have passed, from the result's deadline list. ok is false when the finding has none.
func (r *Result) NextDeadline(f Finding) (DeadlineView, bool) {
	var last DeadlineView
	found := false
	for _, d := range r.Deadlines {
		if !slices.Contains(f.Deadlines, d.ID) {
			continue
		}
		if !d.Passed {
			return d, true
		}
		last, found = d, true
	}
	return last, found
}

// DeadlineViewAt is a deadline as of at, with days remaining (the portal's deadlines panel on
// the injected clock).
func (e *Engine) DeadlineViewAt(d rules.Deadline, at time.Time) DeadlineView {
	return e.deadlineView(d, at)
}

// Days is a count of days in words: "1 day", "27 days" (never "day(s)").
func Days(n int) string {
	if n == 1 || n == -1 {
		return fmt.Sprintf("%d day", n)
	}
	return fmt.Sprintf("%d days", n)
}
