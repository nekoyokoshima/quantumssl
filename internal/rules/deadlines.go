package rules

import (
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

//go:embed deadlines.yaml
var embeddedDeadlines []byte

// ChromeP256Deadline is the deadlines.yaml entry rating guide R15 reads its date from.
const ChromeP256Deadline = "chrome-p256-ca-distrust"

// DeadlineSelector says which findings a deadline applies to. Every set field must match.
type DeadlineSelector struct {
	Profile      []Profile `yaml:"profile"`
	Category     []string  `yaml:"category"`
	Status       []Status  `yaml:"status"`
	ItemContains []string  `yaml:"item_contains"`
	WhenCap      []string  `yaml:"when_cap"`
	// Key is the key a finding is about (a root's key, or the key that made a signature), and
	// Position where in the chain it is. Both come from QuantumSSL's own tables, never from
	// certificate names (D-152).
	Key      []string   `yaml:"key"`
	Position []Position `yaml:"position"`
}

// Deadline is one policy date (NSA/CNSSP 15, NIST IR 8547, executive orders, browsers and operating systems).
type Deadline struct {
	ID        string             `yaml:"id" json:"id"`
	Date      string             `yaml:"date" json:"-"`
	Display   string             `yaml:"display" json:"display"`
	Authority string             `yaml:"authority" json:"authority"`
	Title     string             `yaml:"title" json:"title"`
	Note      string             `yaml:"note" json:"note,omitempty"`
	Source    []string           `yaml:"source" json:"-"`
	AppliesTo []DeadlineSelector `yaml:"applies_to" json:"-"`

	at time.Time
}

// At returns the moment the deadline applies (UTC).
func (d Deadline) At() time.Time { return d.at }

// FindingFacts describes a finding for deadline matching.
type FindingFacts struct {
	Profile  Profile
	Category string
	Status   Status
	Item     string
	Key      string
	Position Position
	// CapsFired are the caps that fired in the same result.
	CapsFired []string
}

// Matches reports whether a selector applies to a finding.
func (s DeadlineSelector) Matches(f FindingFacts) bool {
	if len(s.Profile) > 0 && !slices.Contains(s.Profile, f.Profile) {
		return false
	}
	if len(s.Category) > 0 && !slices.Contains(s.Category, f.Category) {
		return false
	}
	if len(s.Status) > 0 && !slices.Contains(s.Status, f.Status) {
		return false
	}
	if len(s.ItemContains) > 0 && !slices.ContainsFunc(s.ItemContains, func(sub string) bool {
		return strings.Contains(strings.ToLower(f.Item), strings.ToLower(sub))
	}) {
		return false
	}
	if len(s.Key) > 0 && !slices.Contains(s.Key, f.Key) {
		return false
	}
	if len(s.Position) > 0 && !slices.Contains(s.Position, f.Position) {
		return false
	}
	if len(s.WhenCap) > 0 && !slices.ContainsFunc(s.WhenCap, func(c string) bool { return slices.Contains(f.CapsFired, c) }) {
		return false
	}
	return true
}

// Applies reports whether the deadline applies to a finding.
func (d Deadline) Applies(f FindingFacts) bool {
	return slices.ContainsFunc(d.AppliesTo, func(s DeadlineSelector) bool { return s.Matches(f) })
}

type deadlineFile struct {
	Deadlines []Deadline `yaml:"deadlines"`
}

// parseDate reads "2006-01-02" (00:00:00 UTC) or an RFC 3339 date-time.
func parseDate(s string) (time.Time, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("date %q: want YYYY-MM-DD or RFC 3339", s)
	}
	return t.UTC(), nil
}

// parseDeadlines decodes and validates a deadlines document against the rules' sources.
func (r *Rules) parseDeadlines(data []byte) ([]Deadline, error) {
	var f deadlineFile
	if err := strictDecode(data, &f); err != nil {
		return nil, fmt.Errorf("deadlines: decode: %w", err)
	}
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("deadlines/"+format, a...)) }
	seen := map[string]bool{}
	for i := range f.Deadlines {
		d := &f.Deadlines[i]
		if d.ID == "" || seen[d.ID] {
			add("%d: missing or duplicate id %q", i+1, d.ID)
		}
		seen[d.ID] = true
		at, err := parseDate(d.Date)
		if err != nil {
			add("%s: %v", d.ID, err)
		}
		d.at = at
		if d.Display == "" || d.Title == "" || d.Authority == "" {
			add("%s: display, title and authority are required", d.ID)
		}
		if len(d.AppliesTo) == 0 {
			add("%s: applies_to is empty", d.ID)
		}
		for _, s := range d.AppliesTo {
			for _, p := range s.Profile {
				if !slices.Contains(Profiles, p) {
					add("%s: unknown profile %q", d.ID, p)
				}
			}
			for _, st := range s.Status {
				if !slices.Contains(allStatuses, st) {
					add("%s: unknown status %q", d.ID, st)
				}
			}
			for _, p := range s.Position {
				if p != PosLeaf && p != PosCA && p != PosRoot {
					add("%s: unknown position %q", d.ID, p)
				}
			}
		}
		r.checkSources("deadlines/"+d.ID, d.Source, add)
	}
	if !seen[ChromeP256Deadline] {
		add("%s: missing (rating guide R15 needs it)", ChromeP256Deadline)
	}
	return f.Deadlines, errors.Join(errs...)
}

// Deadlines returns every deadline in file order.
func (r *Rules) Deadlines() []Deadline { return slices.Clone(r.deadlines) }

// Deadline returns a deadline by ID.
func (r *Rules) Deadline(id string) (Deadline, bool) {
	i := slices.IndexFunc(r.deadlines, func(d Deadline) bool { return d.ID == id })
	if i < 0 {
		return Deadline{}, false
	}
	return r.deadlines[i], true
}

// LoadDeadlines replaces the rules' deadlines with a parsed document (the embedded
// deadlines.yaml is loaded by Load).
func (r *Rules) LoadDeadlines(data []byte) error {
	d, err := r.parseDeadlines(data)
	if err != nil {
		return err
	}
	r.deadlines = d
	return nil
}
