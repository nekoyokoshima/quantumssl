package report

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"html/template"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// The HTML report (SPEC §9.6, plan §7.5): one self-contained file with inline CSS and no scripts,
// images, fonts or links that load anything. Its first <head> element is a Content-Security-
// Policy that allows only its own <style> element (by hash), so a saved copy opened from disk
// cannot run scripts or load anything either. Every value is escaped by html/template; untrusted
// values are wrapped in <bdi> so right-to-left text cannot reorder what is around it, and none is
// ever put into a URL, style or event attribute.

//go:embed templates/*.html
var templatesFS embed.FS

var htmlTemplates = template.Must(template.New("report").Funcs(template.FuncMap{
	"rfc3339": func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
	"host":    func(h HostName) string { return h.Label(nil) },
	// The brand colour table (GradeToken, StatusToken) as class names: constants, never data.
	"gradeToken":  GradeToken,
	"statusToken": func(id string) string { return StatusToken(rules.Status(id)) },
	// The "What to do" columns only when a row has a remedy (results graded before Phase 3d).
	"findingsRemedies": FindingsHaveRemedies,
	"rulesRemedies":    RulesHaveRemedies,
}).ParseFS(templatesFS, "templates/*.html"))

// reportRules is the HTML report's styling (plan 3c §10.1): the brand tokens as custom
// properties (reportTokens), the same components as the portal reduced to a document (title with
// the lockup, facts, grade badge, status chips, tables, notices), and print rules that keep the
// badge and chips in colour on a white page. Built from constants only; its hash is in the CSP.
const reportRules = `body{margin:0 auto;max-width:70rem;padding:24px;background:var(--surface);color:var(--ink);` +
	`font-family:"IBM Plex Sans",system-ui,-apple-system,"Segoe UI",sans-serif;font-size:15px;line-height:24px}` +
	`h1{font-size:28px;line-height:36px;font-weight:600;margin:0 0 8px}` +
	`h2{font-size:20px;line-height:28px;font-weight:600;margin:40px 0 16px}` +
	`h3,h4{font-size:15px;line-height:24px;font-weight:600;margin:24px 0 8px}` +
	`p,ul,dl{margin:0 0 16px}a{color:var(--petrol)}` +
	`table{border-collapse:collapse;width:100%;margin:0 0 16px;font-size:13px;line-height:20px}` +
	`th,td{border-bottom:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top;overflow-wrap:break-word}` +
	`th{color:var(--ink-muted);font-weight:600}thead{display:table-header-group}tr{break-inside:avoid}` +
	`.target{break-before:page}.target:first-of-type{break-before:auto}` +
	`.report-header{border-bottom:1px solid var(--line);margin-bottom:24px}` +
	`.brand{display:flex;align-items:center;gap:8px;color:var(--ink);margin-bottom:16px}.logo{width:158px;height:32px}` +
	`.mono,code{font-family:"IBM Plex Mono",ui-monospace,"SFMono-Regular",Menlo,monospace;font-size:13px;overflow-wrap:anywhere}` +
	`dl.facts{display:grid;grid-template-columns:max-content 1fr;gap:0 16px}dl.facts dt{color:var(--ink-muted)}dl.facts dd{margin:0}` +
	`.disclaimer,.meta{color:var(--ink-muted);font-size:13px;line-height:20px}` +
	`.grade-block{display:flex;flex-wrap:wrap;gap:24px;align-items:center}.grade-block dl{flex:1 1 280px;min-width:0}` +
	`dl.facts dd{overflow-wrap:anywhere}` +
	`.badge{display:flex;flex-direction:column;align-items:center;justify-content:center;width:128px;height:128px;` +
	`border-radius:12px;color:var(--surface)}` +
	`.badge-label{font-size:13px;line-height:16px;font-weight:600}.badge-letter{font-size:64px;line-height:64px;font-weight:600}` +
	`.chip{display:inline-block;padding:0 6px;border-radius:4px;color:var(--surface);font-size:12px;line-height:20px;font-weight:600;white-space:nowrap}` +
	`.grade-a{background:var(--grade-a)}.grade-b{background:var(--grade-b)}.grade-c{background:var(--grade-c)}` +
	`.grade-f{background:var(--grade-f)}.grade-t{background:var(--grade-t)}` +
	`.notice,.warning,.error{padding:8px 16px;border-radius:8px}.notice{background:var(--petrol-tint)}` +
	`.warning{border:1px solid var(--grade-f)}.error{border:1px solid var(--grade-t)}` +
	`h1,h2,h3,h4{break-after:avoid}` +
	`@media (max-width:600px){body{padding:16px}table{display:block;overflow-x:auto}dl.facts{grid-template-columns:1fr}dl.facts dd{margin-bottom:8px}}` +
	`@media print{body{max-width:none;padding:0;font-size:10pt;line-height:1.4}table{font-size:9pt;line-height:1.35}` +
	`h2{font-size:14pt;line-height:1.3;margin:20px 0 8px}.badge,.chip{-webkit-print-color-adjust:exact;print-color-adjust:exact}}`

// reportTokens are the colour tokens of brand/tokens.json as custom properties.
func reportTokens() string {
	var b strings.Builder
	b.WriteString(":root{")
	for _, t := range []string{"surface", "ink", "ink-muted", "line", "petrol", "petrol-tint", "grade-a", "grade-b", "grade-c", "grade-f", "grade-t"} {
		b.WriteString("--" + t + ":" + BrandColour(t) + ";")
	}
	b.WriteString("}")
	return b.String()
}

// pageSize is the CSS @page size for a paper.
func pageSize(p Paper) string {
	if p == Letter {
		return "letter"
	}
	return "A4"
}

// ReportCSS is the stylesheet of an HTML report for a paper size: the embedded fonts, the page,
// the tokens and the rules.
func ReportCSS(p Paper) string {
	return reportFonts() + `@page{size:` + pageSize(p) + `;margin:18mm 16mm 22mm}` +
		`@page{@bottom-center{content:"Advisory output, not a compliance certification. Page " counter(page) " of " counter(pages);font-size:8pt}}` +
		reportTokens() + reportRules
}

// styleHashes caches each paper's stylesheet hash: the stylesheet is constant per paper.
var styleHashes sync.Map

// StyleHash is the CSP source of an HTML report's <style> element: 'sha256-…'.
func StyleHash(p Paper) string {
	if v, ok := styleHashes.Load(p); ok {
		return v.(string)
	}
	h := sha256.Sum256([]byte(ReportCSS(p)))
	v := "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	styleHashes.Store(p, v)
	return v
}

// HTMLReportCSP is the policy of an HTML report, in its meta element and, when the portal serves
// it, in the response header (with frame-ancestors and sandbox added there).
func HTMLReportCSP(p Paper) string {
	return "default-src 'none'; style-src " + StyleHash(p) + "; font-src data:; base-uri 'none'; form-action 'none'"
}

type htmlData struct {
	*Doc
	Comparison *Comparison
	Footer     string
	Lang       string
	// Head is the CSP meta element and the stylesheet: built here from constants only (the CSS
	// and its hash), never from report data.
	Head template.HTML
	// Logo is the inline lockup, built from the master's paths (htmlbrand.go): a constant.
	Logo template.HTML
}

func logoHTML() template.HTML {
	// #nosec G203 -- a constant: the logo master's path data, escaped, with fixed attributes
	return template.HTML(lockupSVG())
}

func htmlHead(p Paper) template.HTML {
	// #nosec G203 -- constants only: the fixed policy, the fixed stylesheet and its hash
	return template.HTML(`<meta http-equiv="Content-Security-Policy" content="` + HTMLReportCSP(p) + `">` + "\n" +
		`<style>` + ReportCSS(p) + `</style>`)
}

// WriteHTML writes the HTML report.
func WriteHTML(w io.Writer, d *Doc) error {
	var b strings.Builder
	if err := htmlTemplates.ExecuteTemplate(&b, "report.html", htmlData{Doc: d, Footer: Footer, Head: htmlHead(d.Paper), Logo: logoHTML()}); err != nil {
		return err
	}
	_, err := io.WriteString(w, b.String())
	return err
}
