package report

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiRed    = "\x1b[31m"
)

// gradeColor never replaces the letter: colour is only an extra signal (SPEC §9.1).
func gradeColor(g string) string {
	switch {
	case strings.HasPrefix(g, "A"):
		return ansiGreen
	case g == "B" || g == "C":
		return ansiYellow
	}
	return ansiRed
}

func statusColor(s rules.Status) string {
	switch s {
	case rules.Pass:
		return ansiGreen
	case rules.Interim, rules.PQCNonProfile, rules.Unknown:
		return ansiYellow
	case rules.Weak:
		return ansiRed
	}
	return ""
}

type textWriter struct {
	w     *bufio.Writer
	color bool
}

func (t *textWriter) p(format string, a ...any) { fmt.Fprintf(t.w, format+"\n", a...) }

func (t *textWriter) paint(code, s string) string {
	if !t.color || code == "" {
		return s
	}
	return code + s + ansiReset
}

func writeText(w io.Writer, r *Report, o Options) error {
	t := &textWriter{w: bufio.NewWriter(w), color: o.Color}
	t.p("%s %s: PQC readiness report, profile %s (rules %s, rating %s)", r.Tool, r.Build.Version, ProfileName(string(r.Profile)), r.RulesVersion, r.RatingVersion)
	t.p("%s", assessedLine(r))
	t.p("%s", r.Disclaimer)
	for _, it := range r.Items {
		t.p("")
		t.p("%s", t.paint(ansiBold, "== "+it.Source))
		if it.Error != "" || it.Result == nil { // an item without a result is never graded (found by FuzzReportRender)
			if it.Error != "" {
				t.p("Error: %s", it.Error)
			} else {
				t.p("Not graded.")
			}
			if it.TLS != nil {
				t.tls(it)
			}
			continue
		}
		t.item(it)
	}
	return t.w.Flush()
}

func (t *textWriter) item(it Item) {
	res := it.Result
	kind := "endpoint grade"
	if res.Kind == "certificate" {
		kind = "certificate-only grade"
	}
	t.p("Grade: %s   score %s (Table 1: %s), if trusted: %s   [%s]", t.paint(gradeColor(res.Grade), res.Grade), res.Score, res.ScoreGrade, res.IfTrustedGrade, kind)
	if res.Summary != "" {
		t.p("%s", res.Summary)
	}
	if res.Baseline != nil {
		t.p("%s: %s (score %s)", res.Baseline.Label, res.Baseline.Grade, res.Baseline.Score)
		t.p("%s", res.Baseline.Caveat)
	}
	if it.Trust != nil {
		line := "Trust: " + trustWord(it.Trust.Status)
		if it.Trust.Anchor != "" {
			line += ", anchor " + it.Trust.Anchor
		}
		if it.Trust.Detail != "" {
			line += " (" + it.Trust.Detail + ")"
		}
		t.p("%s", line)
		if it.Trust.Hostname != "" {
			match := "matches"
			if it.Trust.Mismatch {
				match = "does NOT match"
			}
			t.p("Hostname: %s %s the certificate", it.Trust.Hostname, match)
		}
	}
	if it.Revocation != nil {
		t.p("Revocation: revoked %s; %s %s", it.Revocation.Revoked, it.Revocation.Method, it.Revocation.Detail)
	}
	for _, h := range res.Inspection {
		t.p("Inspection %s -> %s: %s", h.ID, h.Result, h.Reason)
		t.remedy("  ", h.Sources, h.Remedy)
	}
	if len(res.Caps) == 0 {
		t.p("Caps: none")
	}
	for _, c := range res.Caps {
		srcs, _ := SourceLists(c.Sources, nil)
		t.p("Cap %s (%s): %s [%s] (source: %s)", c.ID, lowerFirst(effectText(c.Effect)), c.Reason, c.Evidence, srcs)
		t.remedy("  ", c.Sources, c.Remedy)
	}
	if res.APlus {
		t.p("A+: awarded")
	} else if len(res.APlusBlockers) > 0 && res.IfTrustedGrade == "A" {
		t.p("A+: not awarded: %s", strings.Join(res.APlusBlockers, "; "))
	}
	for _, n := range append(append([]string{}, it.InputNotes...), res.Notes...) {
		t.p("Note: %s", n)
	}

	t.p("")
	t.p("Categories")
	for _, c := range res.Categories {
		t.p("  %-15s %5s  (weight %d%%, %s)", rules.CategoryName(c.Name), c.Points(), c.Weight, methodText(c.Method))
		for _, i := range c.Items {
			t.p("    %3d  %s", i.Score, rules.ItemName(c.Name, i.Label))
		}
	}

	if it.TLS != nil {
		t.tls(it)
	}

	if len(it.Chain) > 0 {
		t.p("")
		if it.ChainKind != "" {
			t.p("Certificate chain (graded; %s)", chainKindText(it.ChainKind))
		} else {
			t.p("Certificate chain")
		}
		for i, c := range it.Chain {
			t.p("  %d %-12s %s", i, c.Position, c.Subject)
			t.p("    key %s, signature %s, valid %s to %s, sha256 %s", c.Key, c.Signature, c.NotBefore[:10], c.NotAfter[:10], c.SHA256)
		}
		for _, c := range it.OtherCerts {
			t.p("  - unused       %s (%s)", c.Subject, c.Key)
		}
	}
	for _, sc := range it.AlsoServed {
		t.p("")
		if sc.SameAs != "" {
			t.p("Also served (%s): same chain as %s [%s]", chainKindText(sc.Kind), sc.SameAs, sc.Source)
			continue
		}
		t.p("Also served (%s), not graded [%s]", chainKindText(sc.Kind), sc.Source)
		if sc.Trust != nil {
			t.p("  Trust: %s, anchor %s", trustWord(sc.Trust.Status), sc.Trust.Anchor)
		}
		for i, c := range sc.Chain {
			t.p("  %d %-12s %s (key %s, signature %s)", i, c.Position, c.Subject, c.Key, c.Signature)
		}
		for _, f := range sc.Findings {
			if f.Status != rules.Pass {
				t.finding(f)
				t.remedy("        ", f.Sources, f.Remedy)
			}
		}
	}

	t.p("")
	t.p("Advisory checklist (PP-26-4956)")
	for _, c := range res.Checklist {
		t.p("  %d %s %s", c.Action, t.status(c.Status), c.Title)
		switch {
		case len(c.Affected) > 0 || len(c.Path) > 0:
			// The plan in the page's three parts (owner's second-look review).
			t.p("      Mitigation plan")
			if len(c.Affected) > 0 {
				t.p("        Affected algorithms:")
				for _, a := range c.Affected {
					t.p("          - %s", a)
				}
			}
			if len(c.Path) > 0 {
				t.p("        Proposed path:")
				for _, x := range c.Path {
					t.p("          - %s", x)
				}
			}
			if c.Interim != "" {
				t.p("        Interim option: %s", c.Interim)
			}
		case c.POAM != "":
			t.p("      %s", c.POAM)
		}
	}

	t.p("")
	t.p("Findings")
	for _, f := range res.Findings {
		t.finding(f)
		if f.Detail != "" {
			t.p("        %s", f.Detail)
		}
		t.remedy("        ", f.Sources, f.Remedy)
		if srcs, _ := SourceLists(f.Sources, nil); srcs != "" {
			t.p("        Source: %s", srcs)
		}
		if d, ok := res.NextDeadline(f); ok {
			t.p("        Deadline: %s", deadlineText(d))
		}
	}

	if len(res.Deadlines) > 0 {
		t.p("")
		t.p("Deadlines that apply")
		for _, d := range res.Deadlines {
			t.p("  %-17s %s: %s (%s)", d.Display, d.Authority, d.Title, d.Relative())
			if d.Note != "" {
				t.p("                    %s", d.Note)
			}
		}
	}
}

// lowerFirst lowercases the first letter only ("Cap at A-" is "cap at A-").
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// status is a status word padded to the longest one ("Post-quantum, not in profile").
func (t *textWriter) status(s rules.Status) string {
	return t.paint(statusColor(s), fmt.Sprintf("%-28s", s.Word()))
}

// finding is one finding line: action, category and status in words, item.
func (t *textWriter) finding(f rating.Finding) {
	t.p("  [%d] %-22s %s %s", f.Action, rules.CategoryName(f.Category), t.status(f.Status), rules.ItemName(f.Category, f.Item))
}

// assessedLine is the header line with the assessment time (CLI --as-of).
func assessedLine(r *Report) string {
	line := "Assessed as of " + r.AssessedAsOf.UTC().Format(time.RFC3339)
	if r.AsOfOverride {
		line += " (--as-of)"
	}
	return line
}

func deadlineText(d rating.DeadlineView) string {
	return d.Display + " (" + d.Authority + ", " + d.Relative() + ")"
}

// chainKindText explains a chain kind (D-070, D-085).
func chainKindText(kind string) string {
	switch kind {
	case "ml-dsa":
		return "what an ML-DSA-only client gets"
	case "browser":
		return "what Chrome gets"
	case "classical":
		return "what a client without ML-DSA gets"
	}
	return "from a client offering every signature scheme"
}

func (t *textWriter) tls(it Item) {
	t.p("")
	t.p("TLS scan")
	for _, l := range tlsLines(it.TLS) {
		t.p("  %s", l)
	}
}

// remedy prints what to do (Phase 3d) and, only when it cites sources the item does not, what it
// also draws on (owner's checkpoint review, point 3); nothing for no remedy.
func (t *textWriter) remedy(indent string, own []string, r *rating.Remedy) {
	if r == nil || strings.TrimSpace(r.Text) == "" { // nothing to say: no empty "What to do:" line
		return
	}
	t.p("%sWhat to do: %s", indent, r.Text)
	if _, extra := SourceLists(own, r); extra != "" {
		t.p("%sWhat to do also draws on: %s", indent, extra)
	}
}

// GradeLine is a one-line summary used by tests and logs.
func GradeLine(r *rating.Result) string {
	return fmt.Sprintf("%s (score %s, if trusted %s, caps %v)", r.Grade, r.Score, r.IfTrustedGrade, r.CapIDs())
}

// ChainKindText explains a chain kind for the portal's pages (the same text as the reports).
func ChainKindText(kind string) string { return chainKindText(kind) }

// TLSLines renders a TLS scan as plain lines for the portal's pages (the same as the reports).
func TLSLines(r *tlsprobe.Result) []string { return tlsLines(r) }
