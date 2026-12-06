package report

import (
	"embed"
	"encoding/base64"
	"encoding/xml"
	"html"
	"strings"
	"sync"
)

// The brand in the HTML report (plan 3c §10.1, G49): the three Plex fonts the report uses,
// embedded as data: URLs in its one hashed stylesheet, and the horizontal lockup drawn inline
// from the master's paths. Both are copies of brand/ (TestHTMLBrandFiles); the report loads
// nothing.

//go:embed brand/*.woff2 brand/quantumssl-lockup.svg
var brandFS embed.FS

// reportFonts are the @font-face rules: Plex Sans 400 and 600, Plex Mono 400.
var reportFonts = sync.OnceValue(func() string {
	var b strings.Builder
	for _, f := range []struct{ family, weight, file string }{
		{"IBM Plex Sans", "400", "ibm-plex-sans-latin-400-normal.woff2"},
		{"IBM Plex Sans", "600", "ibm-plex-sans-latin-600-normal.woff2"},
		{"IBM Plex Mono", "400", "ibm-plex-mono-latin-400-normal.woff2"},
	} {
		data, err := brandFS.ReadFile("brand/" + f.file)
		if err != nil {
			panic("report: embedded font " + f.file + ": " + err.Error())
		}
		b.WriteString(`@font-face{font-family:"` + f.family + `";font-style:normal;font-weight:` + f.weight +
			`;font-display:swap;src:url(data:font/woff2;base64,` + base64.StdEncoding.EncodeToString(data) + `) format("woff2")}`)
	}
	return b.String()
})

// lockupSVG is the horizontal lockup, drawn with currentColor from the master's path elements
// only: no metadata (the master carries a content-credentials manifest), and only the attributes
// the paths need.
var lockupSVG = sync.OnceValue(func() string {
	src, err := brandFS.ReadFile("brand/quantumssl-lockup.svg")
	if err != nil {
		panic("report: embedded logo: " + err.Error())
	}
	var doc struct {
		ViewBox string    `xml:"viewBox,attr"`
		Paths   []svgPath `xml:"path"`
		Groups  []struct {
			Paths []svgPath `xml:"path"`
		} `xml:"g"`
	}
	if err := xml.Unmarshal(src, &doc); err != nil {
		panic("report: logo: " + err.Error())
	}
	var paths []svgPath
	for _, g := range doc.Groups {
		paths = append(paths, g.Paths...)
	}
	paths = append(paths, doc.Paths...)
	var b strings.Builder
	b.WriteString(`<svg class="logo" xmlns="http://www.w3.org/2000/svg" viewBox="` + html.EscapeString(doc.ViewBox) + `" aria-hidden="true" focusable="false">`)
	for _, p := range paths {
		b.WriteString(`<path`)
		for _, a := range []struct{ k, v string }{{"d", p.D}, {"fill", p.Fill}, {"fill-rule", p.FillRule}, {"stroke", p.Stroke},
			{"stroke-width", p.StrokeWidth}, {"stroke-linecap", p.StrokeLinecap}} {
			if a.v != "" {
				b.WriteString(` ` + a.k + `="` + html.EscapeString(a.v) + `"`)
			}
		}
		b.WriteString(`/>`)
	}
	b.WriteString(`</svg>`)
	return b.String()
})

// svgPath is a path element of the logo master.
type svgPath struct {
	D             string `xml:"d,attr"`
	Fill          string `xml:"fill,attr"`
	FillRule      string `xml:"fill-rule,attr"`
	Stroke        string `xml:"stroke,attr"`
	StrokeWidth   string `xml:"stroke-width,attr"`
	StrokeLinecap string `xml:"stroke-linecap,attr"`
}
