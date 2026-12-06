package report

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/signintech/gopdf"
	"github.com/signintech/gopdf/fontmaker/core"
)

// The PDF report (SPEC §9.6, plan §7.5 and §8): built in by gopdf (D-103), no browser and no
// external tool. Plex Sans and Plex Mono are embedded unmodified (D-104); there is no fallback
// font (G28): every character the run's font cannot draw is printed as [U+XXXX] before gopdf
// sees it. The PDF holds text only: no links, annotations or scripts, and its Info dictionary
// holds our own text and the creation time from the injected clock. gopdf writes no document ID
// (only with encryption, which is not used), so the same input and clock give the same bytes.

//go:embed fonts/*.ttf
var fontFS embed.FS

// Font styles.
const (
	fontSans = "sans"
	fontBold = "sans-semibold"
	fontMono = "mono"
	// fontStatus marks a table column of status words: SemiBold, in the status's colour.
	fontStatus = "status"
)

var fontFiles = map[string]string{
	fontSans: "fonts/IBMPlexSans-Regular.ttf",
	fontBold: "fonts/IBMPlexSans-SemiBold.ttf",
	fontMono: "fonts/IBMPlexMono-Regular.ttf",
}

type pdfFont struct {
	data   []byte
	covers map[rune]bool
}

var (
	fontsOnce sync.Once
	fonts     map[string]*pdfFont
	fontsErr  error
)

// loadFonts reads the embedded fonts and their character maps once.
func loadFonts() (map[string]*pdfFont, error) {
	fontsOnce.Do(func() {
		fonts = map[string]*pdfFont{}
		for name, file := range fontFiles {
			data, err := fontFS.ReadFile(file)
			if err != nil {
				fontsErr = err
				return
			}
			var p core.TTFParser
			if err := p.ParseFontData(data); err != nil {
				fontsErr = fmt.Errorf("report: font %s: %w", file, err)
				return
			}
			f := &pdfFont{data: data, covers: map[rune]bool{}}
			for c, gid := range p.Chars() {
				if gid != 0 && c >= 0 && c <= unicode.MaxRune {
					f.covers[rune(c)] = true
				}
			}
			for _, g := range p.GroupingTables() { // format 12: characters beyond the BMP
				for c := g.StartCharCode; c <= g.EndCharCode && c <= unicode.MaxRune; c++ {
					f.covers[rune(c)] = true
				}
			}
			fonts[name] = f
		}
	})
	return fonts, fontsErr
}

// pdfGlyphMiss is called when gopdf would substitute a glyph; tests set it to fail, since
// escapeFor must have replaced every such character first.
var pdfGlyphMiss = func(rune) {}

// escapeFor replaces every character font cannot draw with [U+XXXX] (G28).
func escapeFor(f *pdfFont, s string) string {
	ok := true
	for _, r := range s {
		if !f.covers[r] {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if f.covers[r] {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "[U+%04X]", r)
		}
	}
	return b.String()
}

// covered reports whether font draws every character of s (HostName.Label's unicodeOK).
func covered(f *pdfFont, s string) bool {
	for _, r := range s {
		if !f.covers[r] {
			return false
		}
	}
	return true
}

// Layout, in points.
const (
	marginX      = 46.0 // about 16 mm
	marginTop    = 51.0 // about 18 mm
	marginBottom = 62.0 // about 22 mm, room for the footer
	bodySize     = 9.0
	tableSize    = 7.5
	cellPad      = 2.5
	lineFactor   = 1.3
)

type pdfWriter struct {
	ctx   context.Context
	g     *gopdf.GoPdf
	fonts map[string]*pdfFont
	w, h  float64
	y     float64
}

// ErrRenderTimeout is returned when rendering runs past its context's deadline (SPEC §9.6: 30 s).
var ErrRenderTimeout = errors.New("report: rendering took too long")

func newPDF(ctx context.Context, paper Paper, title string, created time.Time) (*pdfWriter, error) {
	fs, err := loadFonts()
	if err != nil {
		return nil, err
	}
	size := *gopdf.PageSizeA4
	if paper == Letter {
		size = *gopdf.PageSizeLetter
	}
	g := &gopdf.GoPdf{}
	g.Start(gopdf.Config{PageSize: size})
	g.SetInfo(gopdf.PdfInfo{Title: title, Author: "QuantumSSL", Creator: "QuantumSSL", Producer: "QuantumSSL", CreationDate: created.UTC()})
	opt := gopdf.TtfOption{OnGlyphNotFound: func(r rune) { pdfGlyphMiss(r) }, OnGlyphNotFoundSubstitute: func(rune) rune { return '?' }}
	for _, name := range []string{fontSans, fontBold, fontMono} {
		if err := g.AddTTFFontDataWithOption(name, fs[name].data, opt); err != nil {
			return nil, err
		}
	}
	p := &pdfWriter{ctx: ctx, g: g, fonts: fs, w: size.W, h: size.H}
	p.newPage()
	p.textColour("ink")
	return p, nil
}

func (p *pdfWriter) check() error {
	if p.ctx.Err() != nil {
		return ErrRenderTimeout
	}
	return nil
}

func (p *pdfWriter) newPage() {
	p.g.AddPage()
	p.y = marginTop
}

func (p *pdfWriter) bottom() float64 { return p.h - marginBottom }

// lines wraps s to width in font at size, after escaping what the font cannot draw.
// Our own text may hold line breaks; it is split before escaping, so they stay breaks (untrusted
// values cannot hold one: Clean has shown it as [U+000A] already).
func (p *pdfWriter) lines(font string, size float64, s string, width float64) []string {
	_ = p.g.SetFont(font, "", size)
	var out []string
	for _, para := range strings.Split(s, "\n") {
		para = escapeFor(p.fonts[font], para)
		if strings.TrimSpace(para) == "" {
			out = append(out, "")
			continue
		}
		parts, err := p.g.SplitTextWithWordWrap(para, width)
		if err != nil || len(parts) == 0 {
			parts = []string{para}
		}
		// A word longer than the line is broken by characters.
		for _, part := range parts {
			if w, _ := p.g.MeasureTextWidth(part); w > width {
				if more, err := p.g.SplitText(part, width); err == nil {
					out = append(out, more...)
					continue
				}
			}
			out = append(out, part)
		}
	}
	return out
}

// para writes wrapped text across the page width, breaking pages as needed.
func (p *pdfWriter) para(font string, size float64, s string) error {
	if err := p.check(); err != nil {
		return err
	}
	lh := size * lineFactor
	for _, l := range p.lines(font, size, s, p.w-2*marginX) {
		if p.y+lh > p.bottom() {
			p.newPage()
		}
		_ = p.g.SetFont(font, "", size)
		p.g.SetXY(marginX, p.y)
		if l != "" {
			if err := p.g.Cell(nil, l); err != nil {
				return err
			}
		}
		p.y += lh
	}
	return nil
}

func (p *pdfWriter) gap(h float64) { p.y += h }

// heading starts a block; it moves to a new page when fewer than three lines would follow it.
func (p *pdfWriter) heading(size float64, s string) error {
	if p.y+size*lineFactor+3*bodySize*lineFactor > p.bottom() {
		p.newPage()
	}
	p.gap(size * 0.4)
	return p.para(fontBold, size, s)
}

type pdfCol struct {
	title string
	frac  float64
	font  string
}

// table draws a bordered table; the header row repeats on every page the table spans.
func (p *pdfWriter) table(cols []pdfCol, rows [][]string) error {
	width := p.w - 2*marginX
	lh := tableSize * lineFactor
	wrap := func(cells []string, header bool) ([][]string, float64) {
		out := make([][]string, len(cols))
		n := 1
		for i, c := range cols {
			font := c.font
			if header || font == fontStatus {
				font = fontBold
			}
			out[i] = p.lines(font, tableSize, cells[i], c.frac*width-2*cellPad)
			n = max(n, len(out[i]))
		}
		return out, float64(n)*lh + 2*cellPad
	}
	var titles []string
	for _, c := range cols {
		titles = append(titles, c.title)
	}
	head, headH := wrap(titles, true)
	// A table without titles (the facts lists) has no header row.
	hasHead := strings.TrimSpace(strings.Join(titles, "")) != ""
	if !hasHead {
		headH = 0
	}
	draw := func(cells [][]string, h float64, header bool) error {
		x := marginX
		p.g.SetLineWidth(0.5)
		p.strokeColour("line") // plan 3c §10.2: table rules in the brand's line colour
		for i, c := range cols {
			cw := c.frac * width
			p.g.RectFromUpperLeftWithStyle(x, p.y, cw, h, "D")
			font := c.font
			colour := "ink"
			switch {
			case header:
				font, colour = fontBold, "ink-muted"
			case font == fontStatus:
				// A status word in its status's colour (plan 3c §10.2); the word carries the meaning.
				font = fontBold
				if st, ok := statusWords[strings.Join(cells[i], " ")]; ok {
					colour = StatusToken(st)
				}
			}
			p.textColour(colour)
			_ = p.g.SetFont(font, "", tableSize)
			for j, l := range cells[i] {
				if l == "" {
					continue
				}
				p.g.SetXY(x+cellPad, p.y+cellPad+float64(j)*lh)
				if err := p.g.Cell(nil, l); err != nil {
					return err
				}
			}
			x += cw
		}
		p.textColour("ink")
		p.y += h
		return nil
	}
	if p.y+headH+lh+2*cellPad > p.bottom() {
		p.newPage()
	}
	if hasHead {
		if err := draw(head, headH, true); err != nil {
			return err
		}
	}
	for _, r := range rows {
		if err := p.check(); err != nil {
			return err
		}
		cells, h := wrap(r, false)
		for h > p.bottom()-marginTop-headH { // a row taller than a page is cut
			for i := range cells {
				if len(cells[i]) > 1 {
					cells[i] = cells[i][:len(cells[i])-1]
				}
			}
			h -= lh
		}
		if p.y+h > p.bottom() {
			p.newPage()
			if hasHead {
				if err := draw(head, headH, true); err != nil {
					return err
				}
			}
		}
		if err := draw(cells, h, false); err != nil {
			return err
		}
	}
	p.gap(bodySize * 0.6)
	return nil
}

// facts is a two-column label and value table.
func (p *pdfWriter) facts(rows [][2]string) error {
	var r [][]string
	for _, x := range rows {
		r = append(r, []string{x[0], x[1]})
	}
	return p.table([]pdfCol{{"", 0.25, fontBold}, {"", 0.75, fontSans}}, r)
}

// host shows a host name: the U-label only when Plex Mono draws all of it (G29).
func (p *pdfWriter) host(h HostName) string {
	return h.Label(func(u string) bool { return covered(p.fonts[fontMono], u) })
}

// finish draws the footer on every page and writes the file.
func (p *pdfWriter) finish(w io.Writer, generated time.Time) error {
	n := p.g.GetNumberOfPages()
	for i := 1; i <= n; i++ {
		if err := p.g.SetPage(i); err != nil {
			return err
		}
		_ = p.g.SetFont(fontSans, "", 7.5)
		p.g.SetXY(marginX, p.h-marginBottom+18)
		text := Footer + " Page " + strconv.Itoa(i) + " of " + strconv.Itoa(n) + ". Generated " + brandTime(generated) + "."
		if err := p.g.Cell(nil, text); err != nil {
			return err
		}
	}
	_, err := p.g.WriteTo(w)
	return err
}

// pdfTitle is the Info dictionary title: our own text and the sanitised file-name target.
func pdfTitle(base, target string) string {
	if t := nameTarget(strings.ToLower(target)); t != "target" {
		return base + " " + t
	}
	return base
}

// WritePDF writes the PDF report. ctx bounds the rendering (the CLI and the portal give 30 s).
func WritePDF(ctx context.Context, w io.Writer, d *Doc) error {
	target := ""
	if len(d.Sections) > 0 {
		target = d.Sections[0].Host.ASCII
	}
	p, err := newPDF(ctx, d.Paper, pdfTitle(d.Title, target), d.Generated)
	if err != nil {
		return err
	}
	if err := p.logo(); err != nil {
		return err
	}
	if err := p.para(fontBold, 18, d.Title); err != nil {
		return err
	}
	p.gap(4)
	asOf := brandTime(d.AssessedAsOf)
	if d.AsOfOverride {
		asOf += " (--as-of)"
	}
	head := [][2]string{{"Profile", d.Profile}, {"Tool", d.Tool + " " + d.ToolVersion}, {"Rules version", d.RulesVersion},
		{"Rating version", d.RatingVersion}}
	if d.Origin != "" {
		head = append(head, [2]string{"Source", d.Origin})
	}
	head = append(head, [2]string{"Assessed as of", asOf}, [2]string{"Generated", brandTime(d.Generated)})
	if err := p.facts(head); err != nil {
		return err
	}
	if err := p.para(fontBold, bodySize, Footer); err != nil {
		return err
	}
	for i, s := range d.Sections {
		if i > 0 {
			p.newPage()
		}
		if err := p.section(s); err != nil {
			return err
		}
	}
	return p.finish(w, d.Generated)
}

func (p *pdfWriter) section(s Section) error {
	heading := string(s.Subject)
	switch {
	case s.Kind == "TLS endpoint" && s.Port != "":
		heading = p.host(s.Host) + ":" + s.Port
	case s.Kind == "TLS endpoint":
		heading = p.host(s.Host)
	case heading == "":
		heading = string(s.Source)
	}
	if err := p.heading(14, heading); err != nil {
		return err
	}
	head := [][2]string{{"Input", string(s.Source)}, {"Kind", s.Kind}}
	if s.Kind == "TLS endpoint" {
		head = append(head, [2]string{"Host", p.host(s.Host)})
		if s.Port != "" {
			head = append(head, [2]string{"Port", s.Port})
		}
		if s.SNI.ASCII != "" {
			head = append(head, [2]string{"SNI", p.host(s.SNI)})
		}
		if s.StartTLS != "" {
			head = append(head, [2]string{"STARTTLS", s.StartTLS})
		}
		head = append(head, [2]string{"Address", string(s.Address)})
	}
	if s.Subject != "" {
		head = append(head, [2]string{"Certificate subject", string(s.Subject)})
	}
	if err := p.facts(head); err != nil {
		return err
	}
	if !s.Error.Empty() {
		if err := p.para(fontSans, bodySize, "Not graded: "+s.Error.String()); err != nil {
			return err
		}
	}
	if s.Graded {
		if err := p.graded(s); err != nil {
			return err
		}
	}
	if err := p.chain(s); err != nil {
		return err
	}
	if len(s.Inventory) > 0 {
		if err := p.heading(11, "TLS scan inventory"); err != nil {
			return err
		}
		for _, l := range s.Inventory {
			if err := p.para(fontSans, bodySize, "• "+l.String()); err != nil {
				return err
			}
		}
	}
	for _, w := range s.Warnings {
		if err := p.para(fontBold, bodySize, "Warning: "+w.String()); err != nil {
			return err
		}
	}
	for _, n := range s.Notes {
		if err := p.para(fontSans, bodySize, "Note: "+n.String()); err != nil {
			return err
		}
	}
	return nil
}

func (p *pdfWriter) graded(s Section) error {
	if err := p.heading(11, "Grade"); err != nil {
		return err
	}
	if err := p.badge(s.Grade); err != nil {
		return err
	}
	rows := [][2]string{{"Score", s.Score + " (Table 1 grade " + s.ScoreGrade + ")"}, {"Kind", s.GradeKind}}
	if s.IfTrusted != "" {
		rows = append(rows, [2]string{"If trusted", s.IfTrusted})
	}
	if b := s.Baseline; b != nil {
		rows = append(rows, [2]string{b.Label, b.Grade + " (score " + b.Score + "). " + b.Caveat})
	}
	if err := p.facts(rows); err != nil {
		return err
	}
	if !s.Summary.Empty() { // the grade summary, under the badge (Phase 3d)
		if err := p.para(fontSans, bodySize, s.Summary.String()); err != nil {
			return err
		}
	}
	if err := p.heading(11, "Category scores"); err != nil {
		return err
	}
	var cats [][]string
	for _, c := range s.Categories {
		cats = append(cats, []string{c.Name, c.Score, strconv.Itoa(c.Weight) + "%", c.Method})
	}
	if err := p.table([]pdfCol{{"Category", 0.25, fontSans}, {"Score", 0.15, fontSans}, {"Weight", 0.15, fontSans}, {"Method", 0.45, fontSans}}, cats); err != nil {
		return err
	}
	if err := p.heading(11, "Caps and the A+ rule"); err != nil {
		return err
	}
	if len(s.Rules) == 0 {
		if err := p.para(fontSans, bodySize, "No cap applied."); err != nil {
			return err
		}
	} else {
		var rows [][]string
		for _, r := range s.Rules {
			rows = append(rows, []string{r.ID, r.Effect, withRemedy(r.Reason.String(), r.Remedy), r.Evidence.String(), pdfSources(r.Sources, r.AlsoDrawsOn)})
		}
		// What to do sits on its own line in the reason's cell, and its sources join the row's
		// sources: a sixth column would break words on A4 (Phase 3d plan §7.2).
		if err := p.table([]pdfCol{{"Rule", 0.14, fontSans}, {"Effect", 0.12, fontSans}, {andWhatToDo("Reason", RulesHaveRemedies(s.Rules)), 0.26, fontSans},
			{"Evidence", 0.23, fontSans}, {"Source", 0.25, fontSans}}, rows); err != nil {
			return err
		}
	}
	if s.APlus != "" {
		if err := p.para(fontSans, bodySize, "A+: "+s.APlus); err != nil {
			return err
		}
	}
	if err := p.heading(11, "Advisory checklist"); err != nil {
		return err
	}
	var cl [][]string
	for _, c := range s.Checklist {
		var ev []string
		for _, e := range c.Evidence {
			ev = append(ev, e.String())
		}
		text := strings.Join(ev, "\n")                                   // one evidence item per line (owner's final review)
		if !c.POAM.Empty() && len(c.Affected) == 0 && len(c.Path) == 0 { // results stored before the plan's parts
			text += "\nPlan of action: " + c.POAM.String()
		}
		cl = append(cl, []string{strconv.Itoa(c.Action), c.Title, c.Status, text})
	}
	if err := p.table([]pdfCol{{"Action", 0.08, fontSans}, {"Title", 0.25, fontSans}, {"Status", checklistStatusFrac, fontStatus}, {"Evidence", 0.67 - checklistStatusFrac, fontSans}}, cl); err != nil {
		return err
	}
	if err := p.mitigation(s.Checklist); err != nil {
		return err
	}
	if err := p.heading(11, "Findings"); err != nil {
		return err
	}
	if err := p.findings(s.Findings); err != nil {
		return err
	}
	if s.FindingsTruncated > 0 {
		if err := p.para(fontSans, bodySize, fmt.Sprintf("Truncated: %d more findings; see the JSON report.", s.FindingsTruncated)); err != nil {
			return err
		}
	}
	if len(s.Deadlines) > 0 {
		if err := p.heading(11, "Deadlines that apply"); err != nil {
			return err
		}
		var dl [][]string
		for _, d := range s.Deadlines {
			dl = append(dl, []string{d.Date, d.Authority, d.Title, d.When, d.Note})
		}
		if err := p.table([]pdfCol{{"Date", 0.15, fontSans}, {"Authority", 0.15, fontSans}, {"Deadline", 0.35, fontSans},
			{"When", 0.12, fontSans}, {"Note", 0.23, fontSans}}, dl); err != nil {
			return err
		}
	}
	return nil
}

// mitigation prints the plan of action 6 in the page's three parts (owner's second-look review):
// affected algorithms and the proposed path as lists, and the interim option.
func (p *pdfWriter) mitigation(cl []ChecklistRow) error {
	for _, c := range cl {
		if len(c.Affected) == 0 && len(c.Path) == 0 {
			continue
		}
		if err := p.heading(11, "Mitigation plan"); err != nil {
			return err
		}
		list := func(title string, items []string) error {
			if len(items) == 0 {
				return nil
			}
			if err := p.para(fontBold, bodySize, title); err != nil {
				return err
			}
			for _, it := range items {
				if err := p.para(fontSans, bodySize, "• "+it); err != nil {
					return err
				}
			}
			p.gap(bodySize * 0.4)
			return nil
		}
		var affected []string
		for _, a := range c.Affected {
			affected = append(affected, a.String())
		}
		if err := list("Affected algorithms", affected); err != nil {
			return err
		}
		if err := list("Proposed path", c.Path); err != nil {
			return err
		}
		if c.Interim != "" {
			if err := p.para(fontSans, bodySize, "Interim option: "+c.Interim); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *pdfWriter) findings(fs []FindingRow) error {
	var rows [][]string
	for _, f := range fs {
		action := ""
		if f.Action > 0 {
			action = strconv.Itoa(f.Action)
		}
		rows = append(rows, []string{action, f.Category, f.Item.String(), f.Status, withRemedy(f.Detail.String(), f.Remedy), pdfSources(f.Sources, f.AlsoDrawsOn), f.Deadline})
	}
	// What to do sits on its own line in the detail's cell, and its sources join the row's sources:
	// an eighth column would break words on A4 (Phase 3d plan §7.2).
	return p.table([]pdfCol{{"Action", 0.07, fontSans}, {"Category", 0.12, fontSans}, {"Item", 0.17, fontSans}, {"Status", findingsStatusFrac, fontStatus},
		{andWhatToDo("Detail", FindingsHaveRemedies(fs)), 0.36 - findingsStatusFrac, fontSans}, {"Source", 0.15, fontSans}, {"Deadline", 0.13, fontSans}}, rows)
}

// andWhatToDo names a column that also holds the remedies, when there are any.
func andWhatToDo(title string, remedies bool) string {
	if remedies {
		return title + " and what to do"
	}
	return title
}

// withRemedy adds "What to do: …" on a new line of a cell (Phase 3d).
func withRemedy(text string, remedy Text) string {
	if remedy.Empty() {
		return text
	}
	line := "What to do: " + remedy.String()
	if text == "" {
		return line
	}
	return text + "\n" + line
}

// pdfSources is a Source cell: the item's sources and, on its own line only when the remedy cites
// more, "What to do also draws on: …" (owner's checkpoint review, point 3).
func pdfSources(sources, alsoDrawsOn string) string {
	if alsoDrawsOn == "" {
		return sources
	}
	line := "What to do also draws on: " + alsoDrawsOn
	if sources == "" {
		return line
	}
	return sources + "\n" + line
}

// The status columns are wide enough for the longest word of any status word in SemiBold at the
// table size, on the narrower paper, so no status breaks mid-word (owner's final review;
// TestPDFStatusColumnsFit).
const (
	checklistStatusFrac = 0.17
	findingsStatusFrac  = 0.15
)

// brandTime is a time in the brand format: "6 December 2026, 14:00 UTC".
func brandTime(t time.Time) string { return t.UTC().Format("2 January 2006, 15:04 UTC") }

func (p *pdfWriter) trust(t *TrustRow) error {
	line := "Trust: " + t.Status + "."
	if !t.Anchor.Empty() {
		line += " Anchor: " + t.Anchor.String() + "."
	}
	if !t.Detail.Empty() {
		line += " " + t.Detail.String()
	}
	if err := p.para(fontSans, bodySize, line); err != nil {
		return err
	}
	if t.Hostname.ASCII != "" {
		match := "matches"
		if t.Mismatch {
			match = "does not match"
		}
		return p.para(fontSans, bodySize, "Host name "+p.host(t.Hostname)+" "+match+" the certificate.")
	}
	return nil
}

// certs prints each certificate as a small label and value table: ten columns do not fit a page.
func (p *pdfWriter) certs(rows []CertRow) error {
	for i, c := range rows {
		var sans []string
		for _, h := range c.SANs {
			sans = append(sans, p.host(h))
		}
		if c.MoreSANs > 0 {
			sans = append(sans, fmt.Sprintf("and %d more", c.MoreSANs))
		}
		facts := [][2]string{{"Subject", string(c.Subject)}, {"Issuer", string(c.Issuer)}, {"Key", c.Key},
			{"Signature", c.Signature}, {"Valid", c.NotBefore + " to " + c.NotAfter}}
		if len(sans) > 0 {
			facts = append(facts, [2]string{"SANs", strings.Join(sans, ", ")})
		}
		facts = append(facts, [2]string{"SHA-256", c.SHA256})
		if err := p.para(fontBold, bodySize, fmt.Sprintf("Certificate %d (%s)", i, c.Position)); err != nil {
			return err
		}
		if err := p.facts(facts); err != nil {
			return err
		}
	}
	return nil
}

func (p *pdfWriter) chain(s Section) error {
	if len(s.Chain) == 0 && s.Trust == nil && len(s.AlsoServed) == 0 {
		return nil
	}
	if err := p.heading(11, "Certificate chain"); err != nil {
		return err
	}
	if s.ChainKind != "" {
		if err := p.para(fontSans, bodySize, "Graded chain: "+s.ChainKind+"."); err != nil {
			return err
		}
	}
	if s.Trust != nil {
		if err := p.trust(s.Trust); err != nil {
			return err
		}
	}
	if err := p.para(fontSans, bodySize, "Revocation: "+s.Revocation.String()); err != nil {
		return err
	}
	if err := p.certs(s.Chain); err != nil {
		return err
	}
	if len(s.OtherCerts) > 0 {
		if err := p.para(fontSans, bodySize, "Other certificates in the input, not in the chain:"); err != nil {
			return err
		}
		if err := p.certs(s.OtherCerts); err != nil {
			return err
		}
	}
	for _, sc := range s.AlsoServed {
		if sc.SameAs != "" {
			if err := p.para(fontSans, bodySize, "Also served ("+sc.Kind+"): the same chain as "+sc.SameAs+"."); err != nil {
				return err
			}
			continue
		}
		if err := p.heading(10, "Also served ("+sc.Kind+"), not graded"); err != nil {
			return err
		}
		if sc.Trust != nil {
			if err := p.trust(sc.Trust); err != nil {
				return err
			}
		}
		if err := p.certs(sc.Chain); err != nil {
			return err
		}
		if len(sc.Findings) > 0 {
			if err := p.findings(sc.Findings); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteComparisonPDF writes the comparison report as a PDF.
func WriteComparisonPDF(ctx context.Context, w io.Writer, c *Comparison) error {
	p, err := newPDF(ctx, c.Paper, pdfTitle(c.Title, c.After.Section.Host.ASCII), c.Generated)
	if err != nil {
		return err
	}
	if err := p.logo(); err != nil {
		return err
	}
	if err := p.para(fontBold, 18, c.Title); err != nil {
		return err
	}
	if err := p.para(fontBold, bodySize, Footer); err != nil {
		return err
	}
	p.gap(4)
	rows := [][]string{
		{"Target", c.Before.Heading, c.After.Heading},
		{"Profile", c.Before.Profile, c.After.Profile},
		{"Assessed as of", brandTime(c.Before.AssessedAsOf), brandTime(c.After.AssessedAsOf)},
		{"Grade", c.Before.Grade, c.After.Grade},
		{"Score", c.Before.Score, c.After.Score},
		{"Leaf certificate SHA-256", c.Before.LeafSHA256, c.After.LeafSHA256},
	}
	if err := p.table([]pdfCol{{"", 0.2, fontBold}, {"Before", 0.4, fontSans}, {"After", 0.4, fontSans}}, rows); err != nil {
		return err
	}
	if c.ProfilesDiffer {
		if err := p.para(fontSans, bodySize, "The two results were graded with different profiles, so their grades used different rules."); err != nil {
			return err
		}
	}
	leaf := "unchanged"
	if c.LeafChanged {
		leaf = "changed"
	}
	if err := p.para(fontSans, bodySize, "Grade: "+c.GradeChange+". Score change: "+c.ScoreChange+". Leaf certificate "+leaf+"."); err != nil {
		return err
	}
	if err := p.heading(12, "Category scores"); err != nil {
		return err
	}
	var cats [][]string
	for _, x := range c.Categories {
		cats = append(cats, []string{x.Name, x.Before, x.After, x.Change})
	}
	if err := p.table([]pdfCol{{"Category", 0.4, fontSans}, {"Before", 0.2, fontSans}, {"After", 0.2, fontSans}, {"Change", 0.2, fontSans}}, cats); err != nil {
		return err
	}
	for _, g := range []struct {
		title string
		rows  []RuleRow
	}{{"Caps added", c.CapsAdded}, {"Caps removed", c.CapsRemoved}} {
		if err := p.heading(12, g.title); err != nil {
			return err
		}
		if len(g.rows) == 0 {
			if err := p.para(fontSans, bodySize, "None."); err != nil {
				return err
			}
			continue
		}
		var rs [][]string
		for _, r := range g.rows {
			rs = append(rs, []string{r.ID, r.Effect, r.Reason.String(), r.Sources})
		}
		if err := p.table([]pdfCol{{"Rule", 0.12, fontSans}, {"Effect", 0.15, fontSans}, {"Reason", 0.43, fontSans}, {"Source", 0.3, fontSans}}, rs); err != nil {
			return err
		}
	}
	for _, g := range c.FindingGroups() {
		if err := p.heading(12, "Findings "+strings.ToLower(g.Title)); err != nil {
			return err
		}
		if len(g.Rows) == 0 {
			if err := p.para(fontSans, bodySize, "None."); err != nil {
				return err
			}
			continue
		}
		var rs [][]string
		for _, f := range g.Rows {
			detail := f.Detail.String()
			if g.ShowRemedy && !f.Remedy.Empty() {
				detail = withRemedy(detail, f.Remedy)
			}
			rs = append(rs, []string{f.Category, f.Item.String(), orNone(f.Before), orNone(f.After), detail})
		}
		if err := p.table([]pdfCol{{"Category", 0.14, fontSans}, {"Item", 0.24, fontSans}, {"Before", findingsStatusFrac, fontStatus},
			{"After", findingsStatusFrac, fontStatus}, {"Detail", 0.62 - 2*findingsStatusFrac, fontSans}}, rs); err != nil {
			return err
		}
	}
	return p.finish(w, c.Generated)
}
