package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"golang.org/x/net/idna"
)

// Doc is the one report model behind the HTML, PDF and Markdown reports (SPEC §9.6, plan §7.1),
// for the CLI and the portal alike. It is built from a cleaned copy of a Report (Clean on every
// string), in the order SPEC §9.6 lists.
type Doc struct {
	Title         string
	Tool          string
	ToolVersion   string
	Profile       string // display name, "CNSA 2.0" or "NIST"
	ProfileID     string
	RulesVersion  string
	RatingVersion string
	Origin        string // "CLI" or "portal"
	Generated     time.Time
	AssessedAsOf  time.Time
	AsOfOverride  bool
	Paper         Paper
	Sections      []Section
}

// Footer is printed on every page of every report (SPEC §9.6 item 9).
const Footer = "Advisory output, not a compliance certification."

// MaxFindings is the most findings a report prints per section; the rest are counted (§9.6).
const MaxFindings = 2000

// Paper is the page size of HTML and PDF reports.
type Paper string

// Paper sizes (SPEC §9.6: A4 and US Letter, default A4).
const (
	A4     Paper = "a4"
	Letter Paper = "letter"
)

// ParsePaper reads a paper size; empty is A4.
func ParsePaper(s string) (Paper, error) {
	switch Paper(strings.ToLower(strings.TrimSpace(s))) {
	case "", A4:
		return A4, nil
	case Letter:
		return Letter, nil
	}
	return "", fmt.Errorf("unknown paper size %q (want a4 or letter)", s)
}

// DocMeta is what a Doc needs besides the report.
type DocMeta struct {
	Origin    string    // "CLI" or "portal"
	Generated time.Time // the injected clock
	Paper     Paper
}

// HostName is a host as typed or as found in a certificate: the A-label, and the U-label when it
// decodes cleanly (G29). Renderers show it with Label.
type HostName struct {
	ASCII   string
	Unicode string
}

// NewHostName decodes the U-label of an A-label host name, if it has one.
func NewHostName(host string) HostName {
	h := HostName{ASCII: Clean(host)}
	if strings.Contains(strings.ToLower(h.ASCII), "xn--") {
		if u, err := idna.Lookup.ToUnicode(h.ASCII); err == nil && u != h.ASCII && isClean(u) {
			h.Unicode = u
		}
	}
	return h
}

// Label is "A-label (U-label)", or the A-label alone when there is no U-label or unicodeOK (the
// PDF's font coverage) refuses it. The U-label is never shown alone.
func (h HostName) Label(unicodeOK func(string) bool) string {
	if h.Unicode == "" || (unicodeOK != nil && !unicodeOK(h.Unicode)) {
		return h.ASCII
	}
	return h.ASCII + " (" + h.Unicode + ")"
}

func (h HostName) String() string { return h.Label(nil) }

// Section is one input: a TLS endpoint or a certificate upload.
type Section struct {
	// Header (§9.6 item 1).
	Source    Untrusted
	Kind      string // "TLS endpoint" or "Certificates"
	Host      HostName
	Port      string
	SNI       HostName
	StartTLS  string
	Address   Untrusted
	Subject   Untrusted // certificate result: the leaf's subject
	ChainKind string
	Error     Text

	// Grade (item 2).
	Graded     bool
	Grade      string
	GradeKind  string // "endpoint grade" or "certificate-only grade"
	Score      string
	ScoreGrade string
	IfTrusted  string // set when it differs from Grade (T, M or F from inspection)
	// Summary is the one-sentence grade summary, our own words (Phase 3d); empty for results
	// graded before it.
	Summary  Text
	Baseline *BaselineRow

	Categories []CategoryRow // item 3
	Rules      []RuleRow     // item 4: inspection hits and caps
	APlus      string        // "Awarded", "Not awarded: …" or ""
	Checklist  []ChecklistRow
	Findings   []FindingRow
	// FindingsTruncated counts findings beyond MaxFindings.
	FindingsTruncated int
	Deadlines         []DeadlineRow

	Trust      *TrustRow // item 7
	Revocation Text      // the method and detail quote the certificate's URLs
	Chain      []CertRow
	OtherCerts []CertRow
	AlsoServed []ServedRow

	Inventory []Text // item 8
	Notes     []Text
	Warnings  []Text
}

// BaselineRow is the SSL Labs baseline grade with its caveat (D-075).
type BaselineRow struct{ Label, Grade, Score, Caveat string }

// CategoryRow is one category score.
type CategoryRow struct {
	Name   string
	Weight int
	Score  string
	Method string
}

// RuleRow is a cap or an inspection hit that fired.
type RuleRow struct {
	ID, Effect string
	Reason     Text
	Evidence   Text
	Sources    string
	// Remedy is what to do, our own words (Phase 3d); AlsoDrawsOn lists the remedy's sources that
	// Sources does not already cite (owner's checkpoint review, point 3).
	Remedy      Text
	AlsoDrawsOn string
}

// ChecklistRow is one of the six advisory actions.
type ChecklistRow struct {
	Action   int
	Title    string
	Status   string // a word: Pass, Interim, …
	StatusID string // the code (INTERIM), for page class names only
	Evidence []Text
	POAM     Text
	// The POA&M's parts (D-119), for the portal's "Mitigation plan"; reports print POAM.
	Affected []Text
	Path     []string
	Interim  string
}

// FindingRow is one finding with its next deadline.
type FindingRow struct {
	Action   int
	Category string // in words: "Key exchange"
	Item     Text
	Status   string
	StatusID string // the code (INTERIM), for page class names only
	Detail   Text
	Sources  string
	Deadline string
	// Remedy is what to do, our own words (Phase 3d); empty for passing findings and for results
	// graded before Phase 3d. AlsoDrawsOn lists the remedy's sources that Sources does not already
	// cite (owner's checkpoint review, point 3).
	Remedy      Text
	AlsoDrawsOn string
}

// DeadlineRow is a policy deadline that applies.
type DeadlineRow struct{ Date, Authority, Title, When, Note string }

// TrustRow is the chain's trust result.
type TrustRow struct {
	Status   string
	Anchor   Text
	Detail   Text
	Hostname HostName
	Mismatch bool
}

// CertRow is one certificate (§9.6 item 7).
type CertRow struct {
	Position  string
	Subject   Untrusted
	Issuer    Untrusted
	Key       string // our classification: "ECDSA P-384"
	Signature string
	NotBefore string
	NotAfter  string
	SANs      []HostName
	MoreSANs  int // SANs beyond MaxSANs
	OCSP      []Untrusted
	CRLDP     []Untrusted
	SHA256    string
}

// MaxSANs is the most SANs a report lists per certificate.
const MaxSANs = 100

// ServedRow is a chain served to another kind of client (D-085): reported, not graded.
type ServedRow struct {
	Kind     string
	Source   string // how the chain was collected (our text)
	SameAs   string
	Trust    *TrustRow
	Chain    []CertRow
	Findings []FindingRow
}

// StatusWord is a finding status as a word: reports never use a symbol or a code for it (G28,
// owner's review of the G43 goldens).
func StatusWord(s rules.Status) string { return Clean(s.Word()) }

// ProfileName is a profile's display name.
func ProfileName(p string) string { return Clean(rules.ProfileName(rules.Profile(p))) }

// effectText is a cap's effect in words: "cap:A-" is "Cap at A-", "set:F" is "Set to F".
func effectText(e string) string {
	switch {
	case strings.HasPrefix(e, "cap:"):
		return "Cap at " + strings.TrimPrefix(e, "cap:")
	case strings.HasPrefix(e, "set:"):
		return "Set to " + strings.TrimPrefix(e, "set:")
	}
	return e
}

// MethodText is a scoring method in words: "(best + worst) / 2" (D-099).
func MethodText(m string) string { return methodText(m) }

// methodText is a scoring method in words, as public mode shows it (D-099).
func methodText(m string) string {
	if t, ok := publicMethods[m]; ok {
		return t
	}
	return m
}

// trustWord describes a trust status.
func trustWord(t rating.Trust) string {
	switch t {
	case rating.Trusted:
		return "Trusted"
	case rating.Untrusted:
		return "Not trusted"
	case rating.IssuerMissing:
		return "Issuer missing"
	case rating.Unverifiable:
		return "Cannot be verified"
	}
	return Clean(string(t))
}

// NewDoc builds the document for a report.
func NewDoc(rep *Report, meta DocMeta) (*Doc, error) {
	if rep == nil {
		return nil, errors.New("report: no report")
	}
	r, err := cleanReport(rep)
	if err != nil {
		return nil, err
	}
	if meta.Paper == "" {
		meta.Paper = A4
	}
	d := &Doc{
		Title: "QuantumSSL report", Tool: r.Tool, ToolVersion: r.Build.Version,
		Profile: ProfileName(string(r.Profile)), ProfileID: string(r.Profile),
		RulesVersion: r.RulesVersion, RatingVersion: r.RatingVersion, Origin: meta.Origin,
		Generated: meta.Generated.UTC(), AssessedAsOf: r.AssessedAsOf.UTC(), AsOfOverride: r.AsOfOverride, Paper: meta.Paper,
	}
	for _, it := range r.Items {
		d.Sections = append(d.Sections, newSection(it))
	}
	return d, nil
}

// itemQuoter knows the untrusted values of one item: the input name, the target, SNI and
// address, and every certificate's subject, issuer, SANs and URLs.
func itemQuoter(it Item) *quoter {
	vals := []string{it.Source}
	if it.TLS != nil {
		host, _ := splitTarget(it.TLS.Target)
		vals = append(vals, it.TLS.Target, host, it.TLS.SNI, it.TLS.Address)
	}
	if it.Trust != nil {
		vals = append(vals, it.Trust.Hostname)
	}
	add := func(cs []CertView) {
		for _, c := range cs {
			vals = append(vals, c.Subject, c.Issuer)
			vals = append(vals, c.SANs...)
			vals = append(vals, c.OCSP...)
			vals = append(vals, c.CRLDP...)
		}
	}
	add(it.Chain)
	add(it.OtherCerts)
	for _, sc := range it.AlsoServed {
		add(sc.Chain)
		if sc.Trust != nil {
			vals = append(vals, sc.Trust.Hostname)
		}
	}
	return newQuoter(vals...)
}

func newSection(it Item) Section {
	q := itemQuoter(it)
	s := Section{Source: Untrusted(it.Source), Error: q.text(it.Error), ChainKind: chainKindIf(it.ChainKind)}
	if it.TLS != nil {
		s.Kind = "TLS endpoint"
		host, port := splitTarget(it.TLS.Target)
		s.Host, s.Port, s.SNI, s.StartTLS = NewHostName(host), port, NewHostName(it.TLS.SNI), it.TLS.StartTLS
		s.Address = Untrusted(it.TLS.Address)
		for _, l := range tlsLines(it.TLS) {
			s.Inventory = append(s.Inventory, q.text(l))
		}
	} else {
		s.Kind = "Certificates"
	}
	if len(it.Chain) > 0 && it.TLS == nil {
		s.Subject = Untrusted(it.Chain[0].Subject)
	}
	if it.Trust != nil {
		s.Trust = trustRow(q, it.Trust)
	}
	if rv := it.Revocation; rv != nil {
		s.Revocation = q.text(fmt.Sprintf("Revoked: %s. %s %s", rv.Revoked, rv.Method, rv.Detail))
	} else {
		s.Revocation = plain("Not checked.")
	}
	for _, c := range it.Chain {
		s.Chain = append(s.Chain, certRow(c))
	}
	for _, c := range it.OtherCerts {
		s.OtherCerts = append(s.OtherCerts, certRow(c))
	}
	res := it.Result
	notes := append([]string{}, it.InputNotes...)
	if res != nil {
		notes = append(notes, res.Notes...)
	}
	for _, n := range notes {
		switch {
		case strings.HasPrefix(n, "Warning:"):
			s.Warnings = append(s.Warnings, q.text(n))
		case strings.HasPrefix(n, "Note: ") && len(n) > len("Note: "):
			// The writers label notes themselves ("Note: …"), so the engine's prefix goes.
			n = strings.TrimPrefix(n, "Note: ")
			s.Notes = append(s.Notes, q.text(strings.ToUpper(n[:1])+n[1:]))
		default:
			s.Notes = append(s.Notes, q.text(n))
		}
	}
	for _, sc := range it.AlsoServed {
		row := ServedRow{Kind: chainKindText(sc.Kind), Source: sc.Source}
		if sc.SameAs != "" {
			row.SameAs = chainKindText(sc.SameAs)
		}
		if sc.Trust != nil {
			row.Trust = trustRow(q, sc.Trust)
		}
		for _, c := range sc.Chain {
			row.Chain = append(row.Chain, certRow(c))
		}
		for _, f := range sc.Findings {
			if f.Status != rules.Pass {
				row.Findings = append(row.Findings, findingRow(q, f, nil))
			}
		}
		s.AlsoServed = append(s.AlsoServed, row)
	}
	if res == nil {
		return s
	}
	s.Graded = true
	s.Grade, s.Score, s.ScoreGrade = res.Grade, res.Score.String(), res.ScoreGrade
	s.GradeKind = "endpoint grade"
	if res.Kind == "certificate" {
		s.GradeKind = "certificate-only grade"
	}
	if res.IfTrustedGrade != "" && res.IfTrustedGrade != res.Grade {
		s.IfTrusted = res.IfTrustedGrade
	}
	s.Summary = ours(res.Summary)
	if b := res.Baseline; b != nil {
		s.Baseline = &BaselineRow{Label: b.Label, Grade: b.Grade, Score: b.Score.String(), Caveat: b.Caveat}
	}
	for _, c := range res.Categories {
		s.Categories = append(s.Categories, CategoryRow{Name: rules.CategoryName(c.Name), Weight: c.Weight, Score: c.Points(), Method: methodText(c.Method)})
	}
	for _, h := range res.Inspection {
		row := RuleRow{ID: h.ID, Effect: "Inspection: " + h.Result, Reason: q.text(h.Reason), Evidence: q.text(h.Evidence)}
		row.Sources, row.AlsoDrawsOn = SourceLists(h.Sources, h.Remedy)
		row.Remedy = remedyText(h.Remedy)
		s.Rules = append(s.Rules, row)
	}
	for _, c := range res.Caps {
		row := RuleRow{ID: c.ID, Effect: effectText(c.Effect), Reason: q.text(c.Reason), Evidence: q.text(c.Evidence)}
		row.Sources, row.AlsoDrawsOn = SourceLists(c.Sources, c.Remedy)
		row.Remedy = remedyText(c.Remedy)
		s.Rules = append(s.Rules, row)
	}
	switch {
	case res.APlus:
		s.APlus = "Awarded."
	case len(res.APlusBlockers) > 0 && res.IfTrustedGrade == "A":
		s.APlus = "Not awarded: " + strings.Join(res.APlusBlockers, "; ") + "."
	}
	for _, c := range res.Checklist {
		row := ChecklistRow{Action: c.Action, Title: c.Title, Status: StatusWord(c.Status), StatusID: Clean(string(c.Status)), POAM: q.text(c.POAM),
			Path: c.Path, Interim: Clean(c.Interim)}
		for _, a := range c.Affected {
			row.Affected = append(row.Affected, q.text(a))
		}
		for _, e := range c.Evidence {
			row.Evidence = append(row.Evidence, q.text(e))
		}
		s.Checklist = append(s.Checklist, row)
	}
	for i, f := range res.Findings {
		if i == MaxFindings {
			s.FindingsTruncated = len(res.Findings) - MaxFindings
			break
		}
		s.Findings = append(s.Findings, findingRow(q, f, res))
	}
	for _, dl := range res.Deadlines {
		s.Deadlines = append(s.Deadlines, DeadlineRow{Date: dl.Display, Authority: dl.Authority, Title: dl.Title, When: dl.Relative(), Note: dl.Note})
	}
	return s
}

func findingRow(q *quoter, f rating.Finding, res *rating.Result) FindingRow {
	row := FindingRow{Action: f.Action, Category: rules.CategoryName(f.Category), Item: q.text(rules.ItemName(f.Category, f.Item)),
		Status: StatusWord(f.Status), StatusID: Clean(string(f.Status)), Detail: q.text(f.Detail)}
	row.Sources, row.AlsoDrawsOn = SourceLists(f.Sources, f.Remedy)
	row.Remedy = remedyText(f.Remedy)
	if res != nil {
		if d, ok := res.NextDeadline(f); ok {
			row.Deadline = deadlineText(d)
		}
	}
	return row
}

func trustRow(q *quoter, t *TrustView) *TrustRow {
	return &TrustRow{Status: trustWord(t.Status), Anchor: q.text(t.Anchor), Detail: q.text(t.Detail),
		Hostname: NewHostName(t.Hostname), Mismatch: t.Mismatch}
}

func certRow(c CertView) CertRow {
	row := CertRow{Position: c.Position, Subject: Untrusted(c.Subject), Issuer: Untrusted(c.Issuer), Key: c.Key,
		Signature: c.Signature, NotBefore: dateOf(c.NotBefore), NotAfter: dateOf(c.NotAfter), SHA256: c.SHA256}
	for i, n := range c.SANs {
		if i == MaxSANs {
			row.MoreSANs = len(c.SANs) - MaxSANs
			break
		}
		row.SANs = append(row.SANs, NewHostName(n))
	}
	for _, u := range c.OCSP {
		row.OCSP = append(row.OCSP, Untrusted(u))
	}
	for _, u := range c.CRLDP {
		row.CRLDP = append(row.CRLDP, Untrusted(u))
	}
	return row
}

// dateOf is the date part of an RFC 3339 time, or the value as it is.
func dateOf(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func chainKindIf(kind string) string {
	if kind == "" {
		return ""
	}
	return chainKindText(kind)
}

// splitTarget splits "host:port" (IPv6 in brackets).
func splitTarget(t string) (host, port string) {
	i := strings.LastIndexByte(t, ':')
	if i < 0 || strings.Contains(t[i+1:], "]") {
		return t, ""
	}
	return strings.Trim(t[:i], "[]"), t[i+1:]
}

// Heading is a section's one-line title: the target or the certificate subject.
func (s Section) Heading() string {
	switch {
	case s.Kind == "TLS endpoint" && s.Port != "":
		return s.Host.Label(nil) + ":" + s.Port
	case s.Kind == "TLS endpoint":
		return s.Host.Label(nil)
	case s.Subject != "":
		return string(s.Subject)
	}
	return string(s.Source)
}

// ours is a sentence of our own words as Text: one span that is never marked untrusted, so no
// certificate value it happens to contain is quoted in it (remedies and the grade summary).
func ours(s string) Text {
	s = Clean(s)
	if s == "" {
		return nil
	}
	return Text{{S: s}}
}

// remedyText returns a remedy's sentence, or nothing for no remedy.
func remedyText(r *rating.Remedy) Text {
	if r == nil {
		return nil
	}
	return ours(r.Text)
}

// SourceLists returns an item's sources once each, and the remedy's sources that the item does
// not already cite, each as one "; "-separated list (owner's checkpoint review, point 3: "Source:
// …" and, only when there is something extra, "What to do also draws on: …").
//
// A set keeps it linear in the number of sources (review 6, R6-L1: a crafted stored row near the
// 256 KiB cap holds tens of thousands).
func SourceLists(own []string, remedy *rating.Remedy) (sources, alsoDrawsOn string) {
	seen := map[string]bool{}
	add := func(list []string, s string) []string {
		if s = Clean(s); s == "" || seen[s] {
			return list
		}
		seen[s] = true
		return append(list, s)
	}
	var out, extra []string
	for _, s := range own {
		out = add(out, s)
	}
	if remedy != nil {
		for _, s := range remedy.Sources {
			extra = add(extra, s)
		}
	}
	return strings.Join(out, "; "), strings.Join(extra, "; ")
}

// HasRemedies reports whether any finding of the section has a remedy (results graded before
// Phase 3d have none, and pages then keep the heading "Findings").
func (s Section) HasRemedies() bool { return FindingsHaveRemedies(s.Findings) }

// FindingsHaveRemedies reports whether any of the rows has a remedy: a report shows its "What to
// do" column only then, so a result graded before Phase 3d looks as it did.
func FindingsHaveRemedies(rows []FindingRow) bool {
	return slices.ContainsFunc(rows, func(f FindingRow) bool { return !f.Remedy.Empty() })
}

// RulesHaveRemedies is FindingsHaveRemedies for caps and inspection hits.
func RulesHaveRemedies(rows []RuleRow) bool {
	return slices.ContainsFunc(rows, func(r RuleRow) bool { return !r.Remedy.Empty() })
}

// ChangesHaveRemedies is FindingsHaveRemedies for a comparison group.
func ChangesHaveRemedies(rows []FindingChange) bool {
	return slices.ContainsFunc(rows, func(f FindingChange) bool { return !f.Remedy.Empty() })
}
