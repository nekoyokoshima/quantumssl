package report

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// The Markdown report (SPEC §9.6, plan §7.5), written from the Doc model, so the CLI and the
// portal share it (G43). Only values from a certificate or a server are code spans (mdCode):
// subjects, issuers, SANs, URLs, host names, addresses and the input name. Our own text (reasons,
// details, titles, sources) is plain text escaped with md, and in a sentence that quotes such a
// value only the value is a code span (owner's review of the G43 goldens). Headings, links and
// emphasis come only from our own text.

// mdEscaper escapes our own text: Markdown and HTML syntax, and the characters that start a GFM
// autolink ("://", "www.", "@"), so text that is not a quoted value never becomes a link.
var mdEscaper = strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", ">", "&gt;", "`", "\\`", "*", `\*`, "_", `\_`,
	"[", `\[`, "]", `\]`, "#", `\#`, "\n", " ", "://", `\://`, "@", `\@`)

// wwwDot is "www." in any case: some renderers link it case-insensitively (found by FuzzUntrusted).
var wwwDot = regexp.MustCompile(`(?i)www\.`)

// md escapes our own text for a Markdown line or table cell.
func md(s string) string {
	return wwwDot.ReplaceAllStringFunc(mdEscaper.Replace(s), func(m string) string { return m[:3] + `\.` })
}

// mdListStart is an ordered-list marker at the start of a line: up to nine digits and "." or ")".
var mdListStart = regexp.MustCompile(`^\d{1,9}[.)]`)

// mdLineStart keeps already-escaped text that begins a line of its own as a paragraph: no leading
// spaces (four make a code block) and no list or thematic-break marker ("-", "+", "1." or "1)") at
// its start. md() escapes the other block markers ("*", "_", "#", ">") everywhere (review 6,
// R6-I2: the grade summary and the baseline line).
func mdLineStart(s string) string {
	s = strings.TrimLeft(s, " \t")
	switch {
	case strings.HasPrefix(s, "-"), strings.HasPrefix(s, "+"):
		return `\` + s
	case mdListStart.MatchString(s):
		i := strings.IndexAny(s, ".)")
		return s[:i] + `\` + s[i:]
	}
	return s
}

// mc prints an untrusted value in a table cell.
func mc(u Untrusted) string { return mdCode(string(u), true) }

// mt prints a sentence: our text escaped, the values it quotes as code spans.
func mt(t Text, cell bool) string {
	var b strings.Builder
	for _, s := range t {
		if s.Untrusted {
			b.WriteString(mdCode(s.S, cell))
		} else {
			b.WriteString(md(s.S))
		}
	}
	return b.String()
}

// mh prints a host name in a table cell or line.
func mh(h HostName, cell bool) string { return mdCode(h.Label(nil), cell) }

func writeMarkdown(w io.Writer, r *Report, o Options) error {
	d, err := NewDoc(r, o.meta(r))
	if err != nil {
		return err
	}
	return WriteMarkdown(w, d)
}

// WriteMarkdown writes the Markdown report.
func WriteMarkdown(w io.Writer, d *Doc) error {
	b := bufio.NewWriter(w)
	p := func(format string, a ...any) { fmt.Fprintf(b, format+"\n", a...) }
	mdHeader(p, d)
	for _, s := range d.Sections {
		p("")
		p("## %s", mdCode(s.Heading(), false))
		p("")
		mdSection(p, s)
	}
	p("")
	p("---")
	p("")
	p("%s Generated %s.", md(Footer), d.Generated.Format(time.RFC3339))
	return b.Flush()
}

func mdHeader(p func(string, ...any), d *Doc) {
	p("# %s", md(d.Title))
	p("")
	p("| | |")
	p("|---|---|")
	p("| Profile | %s |", md(d.Profile))
	p("| Tool | %s %s |", md(d.Tool), md(d.ToolVersion))
	p("| Rules version | %s |", md(d.RulesVersion))
	p("| Rating version | %s |", md(d.RatingVersion))
	if d.Origin != "" {
		p("| Source | %s |", md(d.Origin))
	}
	p("| Generated | %s |", d.Generated.Format(time.RFC3339))
	p("")
	asOf := d.AssessedAsOf.Format(time.RFC3339)
	if d.AsOfOverride {
		asOf += " (--as-of)"
	}
	p("Assessed as of %s.", asOf)
	p("")
	p("> %s", md(Footer))
}

func mdSection(p func(string, ...any), s Section) {
	p("| | |")
	p("|---|---|")
	p("| Input | %s |", mc(s.Source))
	p("| Kind | %s |", md(s.Kind))
	if s.Kind == "TLS endpoint" {
		p("| Host | %s |", mh(s.Host, true))
		if s.Port != "" {
			p("| Port | %s |", md(s.Port))
		}
		if s.SNI.ASCII != "" {
			p("| SNI | %s |", mh(s.SNI, true))
		}
		if s.StartTLS != "" {
			p("| STARTTLS | %s |", md(s.StartTLS))
		}
		p("| Address | %s |", mc(s.Address))
	}
	if s.Subject != "" {
		p("| Certificate subject | %s |", mc(s.Subject))
	}
	if !s.Error.Empty() {
		p("")
		p("Error: %s", mt(s.Error, false))
	}
	if s.Graded {
		p("")
		p("### Grade")
		p("")
		p("| Grade | Score | Table 1 | If trusted | Kind |")
		p("|---|---|---|---|---|")
		ifTrusted := s.IfTrusted
		if ifTrusted == "" {
			ifTrusted = "same"
		}
		p("| **%s** | %s | %s | %s | %s |", md(s.Grade), md(s.Score), md(s.ScoreGrade), md(ifTrusted), md(s.GradeKind))
		if !s.Summary.Empty() {
			p("")
			p("%s", mdLineStart(mt(s.Summary, false)))
		}
		if b := s.Baseline; b != nil {
			p("")
			p("%s: **%s** (score %s). %s", mdLineStart(md(b.Label)), md(b.Grade), md(b.Score), md(b.Caveat))
		}
		p("")
		p("### Categories")
		p("")
		p("| Category | Score | Weight | Method |")
		p("|---|---|---|---|")
		for _, c := range s.Categories {
			p("| %s | %s | %d%% | %s |", md(c.Name), md(c.Score), c.Weight, md(c.Method))
		}
		p("")
		p("### Caps and the A+ rule")
		p("")
		if len(s.Rules) == 0 {
			p("No cap applied.")
		} else {
			withRemedy := RulesHaveRemedies(s.Rules)
			if withRemedy {
				p("| Rule | Effect | Reason | Evidence | What to do | Source |")
				p("|---|---|---|---|---|---|")
			} else {
				p("| Rule | Effect | Reason | Evidence | Source |")
				p("|---|---|---|---|---|")
			}
			for _, r := range s.Rules {
				remedy := ""
				if withRemedy {
					remedy = " " + mt(r.Remedy, true) + " |"
				}
				p("| %s | %s | %s | %s |%s %s |", md(r.ID), md(r.Effect), mt(r.Reason, true), mt(r.Evidence, true), remedy, mdSources(r.Sources, r.AlsoDrawsOn))
			}
		}
		if s.APlus != "" {
			p("")
			p("A+: %s", md(s.APlus))
		}
		p("")
		p("### Advisory checklist")
		p("")
		p("| Action | Title | Status | Evidence |")
		p("|---|---|---|---|")
		for _, c := range s.Checklist {
			var ev []string
			for _, e := range c.Evidence {
				ev = append(ev, mt(e, true))
			}
			p("| %d | %s | %s | %s |", c.Action, md(c.Title), md(c.Status), strings.Join(ev, "; "))
		}
		for _, c := range s.Checklist {
			switch {
			case len(c.Affected) > 0 || len(c.Path) > 0:
				// The plan in the page's three parts (owner's second-look review).
				p("")
				p("#### Mitigation plan")
				if len(c.Affected) > 0 {
					p("")
					p("Affected algorithms:")
					p("")
					for _, a := range c.Affected {
						p("- %s", mt(a, false))
					}
				}
				if len(c.Path) > 0 {
					p("")
					p("Proposed path:")
					p("")
					for _, x := range c.Path {
						p("- %s", md(x))
					}
				}
				if c.Interim != "" {
					p("")
					p("Interim option: %s", md(c.Interim))
				}
			case !c.POAM.Empty():
				p("")
				p("Action %d plan of action: %s", c.Action, mt(c.POAM, false))
			}
		}
		p("")
		p("### Findings")
		p("")
		mdFindings(p, s.Findings)
		if s.FindingsTruncated > 0 {
			p("")
			p("Truncated: %d more findings; see the JSON report.", s.FindingsTruncated)
		}
		if len(s.Deadlines) > 0 {
			p("")
			p("### Deadlines that apply")
			p("")
			p("| Date | Authority | Deadline | When | Note |")
			p("|---|---|---|---|---|")
			for _, dl := range s.Deadlines {
				p("| %s | %s | %s | %s | %s |", md(dl.Date), md(dl.Authority), md(dl.Title), md(dl.When), md(dl.Note))
			}
		}
	}
	mdChain(p, s)
	if len(s.Inventory) > 0 {
		p("")
		p("### TLS scan inventory")
		p("")
		for _, l := range s.Inventory {
			p("- %s", mt(l, false))
		}
	}
	for _, w := range s.Warnings {
		p("")
		p("**Warning:** %s", mt(w, false))
	}
	for _, n := range s.Notes {
		p("")
		p("Note: %s", mt(n, false))
	}
}

// mdFindings writes a findings table; the "What to do" column is there only when a row has a
// remedy (results graded before Phase 3d have none).
func mdFindings(p func(string, ...any), rows []FindingRow) {
	withRemedy := FindingsHaveRemedies(rows)
	if withRemedy {
		p("| Action | Category | Item | Status | Detail | What to do | Source | Deadline |")
		p("|---|---|---|---|---|---|---|---|")
	} else {
		p("| Action | Category | Item | Status | Detail | Source | Deadline |")
		p("|---|---|---|---|---|---|---|")
	}
	for _, f := range rows {
		action := ""
		if f.Action > 0 {
			action = fmt.Sprint(f.Action)
		}
		remedy := ""
		if withRemedy {
			remedy = " " + mt(f.Remedy, true) + " |"
		}
		p("| %s | %s | %s | %s | %s |%s %s | %s |", action, md(f.Category), mt(f.Item, true), md(f.Status), mt(f.Detail, true), remedy, mdSources(f.Sources, f.AlsoDrawsOn), md(f.Deadline))
	}
}

// mdSources is a Source cell: the item's sources and, only when the remedy cites more, "What to do
// also draws on: …" (owner's checkpoint review, point 3).
func mdSources(sources, alsoDrawsOn string) string {
	out := md(sources)
	if alsoDrawsOn != "" {
		if out != "" {
			out += ". "
		}
		out += "What to do also draws on: " + md(alsoDrawsOn)
	}
	return out
}

func mdTrust(p func(string, ...any), t *TrustRow) {
	line := "Trust: " + md(t.Status) + "."
	if !t.Anchor.Empty() {
		line += " Anchor: " + mt(t.Anchor, false) + "."
	}
	if !t.Detail.Empty() {
		line += " " + mt(t.Detail, false)
	}
	p("%s", line)
	if t.Hostname.ASCII != "" {
		match := "matches"
		if t.Mismatch {
			match = "does not match"
		}
		p("")
		p("Host name %s %s the certificate.", mh(t.Hostname, false), match)
	}
}

func mdCerts(p func(string, ...any), rows []CertRow) {
	p("| # | Position | Subject | Issuer | Key | Signature | Valid from | Valid to | SANs | SHA-256 |")
	p("|---|---|---|---|---|---|---|---|---|---|")
	for i, c := range rows {
		var sans []string
		for _, h := range c.SANs {
			sans = append(sans, mh(h, true))
		}
		if c.MoreSANs > 0 {
			sans = append(sans, fmt.Sprintf("and %d more", c.MoreSANs))
		}
		p("| %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |", i, md(c.Position), mc(c.Subject), mc(c.Issuer), md(c.Key),
			md(c.Signature), md(c.NotBefore), md(c.NotAfter), strings.Join(sans, ", "), md(c.SHA256))
	}
}

func mdChain(p func(string, ...any), s Section) {
	if len(s.Chain) == 0 && s.Trust == nil && len(s.AlsoServed) == 0 {
		return
	}
	p("")
	p("### Certificate chain")
	p("")
	if s.ChainKind != "" {
		p("Graded chain: %s.", md(s.ChainKind))
		p("")
	}
	if s.Trust != nil {
		mdTrust(p, s.Trust)
		p("")
	}
	p("Revocation: %s", mt(s.Revocation, false))
	if len(s.Chain) > 0 {
		p("")
		mdCerts(p, s.Chain)
	}
	if len(s.OtherCerts) > 0 {
		p("")
		p("Other certificates in the input, not in the chain:")
		p("")
		mdCerts(p, s.OtherCerts)
	}
	for _, sc := range s.AlsoServed {
		p("")
		if sc.SameAs != "" {
			p("Also served (%s): the same chain as %s.", md(sc.Kind), md(sc.SameAs))
			continue
		}
		p("#### Also served (%s), not graded", md(sc.Kind))
		p("")
		if sc.Trust != nil {
			mdTrust(p, sc.Trust)
			p("")
		}
		mdCerts(p, sc.Chain)
		if len(sc.Findings) > 0 {
			p("")
			mdFindings(p, sc.Findings)
		}
	}
}
