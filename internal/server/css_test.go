package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/web"
)

// cssRule is one rule of app.css: its selectors, its declarations in order, and the at-rule it
// sits in ("" at the top level, "@media (...)", "@font-face").
type cssRule struct {
	selectors []string
	decls     [][2]string
	at        string
}

func (r cssRule) get(prop string) string {
	v := ""
	for _, d := range r.decls {
		if d[0] == prop {
			v = d[1]
		}
	}
	return v
}

func (r cssRule) has(sel string) bool {
	for _, s := range r.selectors {
		if s == sel {
			return true
		}
	}
	return false
}

var cssCommentRE = regexp.MustCompile(`(?s)/\*.*?\*/`)

// parseCSS reads app.css into rules. The sheet is plain (no nesting beyond one at-rule, no braces
// in strings), and the parser fails the test on anything else.
func parseCSS(t *testing.T) []cssRule {
	t.Helper()
	b, err := fs.ReadFile(web.Static, "static/app.css")
	require.NoError(t, err)
	src := cssCommentRE.ReplaceAllString(string(b), "")
	var out []cssRule
	var parse func(s, at string)
	parse = func(s, at string) {
		for {
			s = strings.TrimSpace(s)
			if s == "" {
				return
			}
			open := strings.IndexByte(s, '{')
			require.GreaterOrEqual(t, open, 0, "css: text outside a rule: %q", s)
			head := strings.TrimSpace(s[:open])
			depth, end := 0, -1
			for i := open; i < len(s); i++ {
				switch s[i] {
				case '{':
					depth++
				case '}':
					depth--
				}
				if depth == 0 {
					end = i
					break
				}
			}
			require.Greater(t, end, open, "css: unbalanced braces after %q", head)
			body := s[open+1 : end]
			s = s[end+1:]
			if strings.HasPrefix(head, "@media") {
				require.Empty(t, at, "css: nested at-rules")
				parse(body, head)
				continue
			}
			r := cssRule{at: at}
			if head == "@font-face" {
				r.at = head
			} else {
				require.False(t, strings.HasPrefix(head, "@"), "css: unexpected at-rule %q", head)
				for _, sel := range strings.Split(head, ",") {
					r.selectors = append(r.selectors, strings.Join(strings.Fields(sel), " "))
				}
			}
			require.NotContains(t, body, "{", "css: nested rule in %q", head)
			for _, d := range strings.Split(body, ";") {
				d = strings.TrimSpace(d)
				if d == "" {
					continue
				}
				k, v, ok := strings.Cut(d, ":")
				require.True(t, ok, "css: bad declaration %q in %q", d, head)
				r.decls = append(r.decls, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
			}
			out = append(out, r)
		}
	}
	parse(src, "")
	require.NotEmpty(t, out)
	return out
}

// rootVars are the custom properties of the :root rule.
func rootVars(t *testing.T, rs []cssRule) map[string]string {
	t.Helper()
	for _, r := range rs {
		if r.at == "" && r.has(":root") {
			vars := map[string]string{}
			for _, d := range r.decls {
				if strings.HasPrefix(d[0], "--") {
					vars[d[0]] = d[1]
				}
			}
			return vars
		}
	}
	t.Fatal("css: no :root rule")
	return nil
}

// brandDoc is brand/tokens.json.
type brandDoc struct {
	Color struct {
		Tokens []struct {
			Name  string
			Value map[string]string
		}
	}
	Type struct {
		Families map[string]string
		Groups   []struct {
			Styles []struct {
				Name       string
				FontSize   string
				LineHeight string
				FontWeight json.Number
			}
		}
	}
	Spacing struct {
		Tokens []struct{ Name, Value string }
	}
	Radius struct {
		Tokens []struct{ Name, Value string }
	}
}

func readBrandDoc(t *testing.T) brandDoc {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "brand", "tokens.json"))
	require.NoError(t, err)
	var d brandDoc
	require.NoError(t, json.Unmarshal(b, &d))
	return d
}

// wantRootVars is every token of tokens.json as the custom property app.css must declare.
func wantRootVars(t *testing.T) map[string]string {
	t.Helper()
	d := readBrandDoc(t)
	want := map[string]string{}
	for _, c := range d.Color.Tokens {
		want["--"+c.Name] = c.Value["light"]
	}
	for name, v := range d.Type.Families {
		want["--font-"+name] = v
	}
	for _, g := range d.Type.Groups {
		for _, s := range g.Styles {
			want["--"+s.Name+"-size"] = s.FontSize
			want["--"+s.Name+"-line"] = s.LineHeight
			want["--"+s.Name+"-weight"] = s.FontWeight.String()
		}
	}
	for _, s := range d.Spacing.Tokens {
		want["--"+s.Name] = s.Value
	}
	for _, s := range d.Radius.Tokens {
		want["--"+s.Name] = s.Value
	}
	require.Len(t, want, 12+2+27+5+3, "tokens.json has the expected number of tokens")
	return want
}

var (
	colourLiteralRE = regexp.MustCompile(`(?i)#[0-9a-f]{3,8}\b|\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(`)
	namedColourRE   = regexp.MustCompile(`(?i)\b(` + strings.Join(cssNamedColours, "|") + `)\b`)
	varRE           = regexp.MustCompile(`var\((--[a-z0-9-]+)\)`)
	urlRE           = regexp.MustCompile(`url\(([^)]*)\)`)
)

// cssNamedColours are the CSS named colours (CSS Color 4 §6.1) that a value could use instead of
// a token. "transparent", "currentColor" and the system colours (CanvasText) are allowed.
var cssNamedColours = strings.Fields(`aliceblue antiquewhite aqua aquamarine azure beige bisque black
blanchedalmond blue blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue
cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki
darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue
darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey
dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green
greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen
lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey
lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue
lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid
mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred
midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered
orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum
powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen
seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan teal
thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen`)

// Plan 3c §3.1: :root holds every token of tokens.json with its exact value and nothing else;
// outside :root there is no colour literal, every type value and every gap is a token, and every
// url() is a file in /static/.
func TestCSS_Tokens(t *testing.T) {
	t.Parallel()
	rs := parseCSS(t)
	assert.Equal(t, wantRootVars(t), rootVars(t, rs), "app.css :root equals brand/tokens.json")
	vars := rootVars(t, rs)
	spaceOK := regexp.MustCompile(`^(0|auto|var\(--space-(1|2|4|6|10)\))$`)
	for _, r := range rs {
		if r.at == "" && r.has(":root") {
			assert.Equal(t, "light", r.get("color-scheme"), "light theme only")
			continue
		}
		where := strings.Join(r.selectors, ", ") + " " + r.at
		for _, d := range r.decls {
			prop, val := d[0], d[1]
			assert.False(t, strings.HasPrefix(prop, "--"), "%s: custom property outside :root", where)
			assert.Empty(t, colourLiteralRE.FindString(val), "%s: colour literal in %s", where, prop)
			if !strings.HasPrefix(prop, "font-family") || r.at != "@font-face" {
				if m := namedColourRE.FindString(strings.ReplaceAll(val, `"`, "")); m != "" && !strings.Contains(val, "url(") {
					t.Errorf("%s: named colour %q in %s", where, m, prop)
				}
			}
			for _, m := range varRE.FindAllStringSubmatch(val, -1) {
				_, ok := vars[m[1]]
				assert.True(t, ok, "%s: unknown token %s", where, m[1])
			}
			if r.at == "@font-face" {
				continue
			}
			switch prop {
			case "font-size", "line-height", "font-weight", "font-family":
				assert.Regexp(t, `^(var\(--[a-z0-9-]+\)|inherit)$`, val, "%s: %s is not a token", where, prop)
			case "border-radius":
				assert.Regexp(t, `^(0|var\(--radius-(sm|md|lg)\))$`, val, "%s: radius is not a token", where)
			case "margin", "margin-top", "margin-right", "margin-bottom", "margin-left", "padding", "padding-top",
				"padding-right", "padding-bottom", "padding-left", "gap", "row-gap", "column-gap":
				for _, part := range strings.Fields(val) {
					assert.Regexp(t, spaceOK, part, "%s: %s %q is not a space token", where, prop, val)
				}
			case "font":
				t.Errorf("%s: use font-family, font-size and line-height tokens, not the font shorthand", where)
			}
		}
	}
	// Every url() is a file served from /static/ (fonts and the logo masters).
	b, err := fs.ReadFile(web.Static, "static/app.css")
	require.NoError(t, err)
	urls := urlRE.FindAllStringSubmatch(string(b), -1)
	require.NotEmpty(t, urls)
	for _, m := range urls {
		u := strings.Trim(m[1], `"'`)
		require.True(t, strings.HasPrefix(u, "/static/"), "url %q is not under /static/", u)
		_, err := fs.Stat(web.Static, "static/"+strings.TrimPrefix(u, "/static/"))
		assert.NoError(t, err, "url %q names a missing file", u)
	}
}

// Plan 3c §3.2: @font-face for the four self-hosted Plex files, font-display swap.
func TestCSS_FontFaces(t *testing.T) {
	t.Parallel()
	var faces []string
	for _, r := range parseCSS(t) {
		if r.at != "@font-face" {
			continue
		}
		assert.Equal(t, "swap", r.get("font-display"))
		assert.Equal(t, "normal", r.get("font-style"))
		faces = append(faces, r.get("font-family")+" "+r.get("font-weight")+" "+r.get("src"))
	}
	assert.ElementsMatch(t, []string{
		`"IBM Plex Sans" 400 url("/static/fonts/ibm-plex-sans-latin-400-normal.woff2") format("woff2")`,
		`"IBM Plex Sans" 600 url("/static/fonts/ibm-plex-sans-latin-600-normal.woff2") format("woff2")`,
		`"IBM Plex Mono" 400 url("/static/fonts/ibm-plex-mono-latin-400-normal.woff2") format("woff2")`,
		`"IBM Plex Mono" 500 url("/static/fonts/ibm-plex-mono-latin-500-normal.woff2") format("woff2")`,
	}, faces)
}

// luminance is the WCAG 2.2 relative luminance of a #RRGGBB colour.
func luminance(t *testing.T, hex string) float64 {
	t.Helper()
	require.Regexp(t, `^#[0-9A-Fa-f]{6}$`, hex)
	n, err := strconv.ParseUint(hex[1:], 16, 32)
	require.NoError(t, err)
	ch := func(v uint64) float64 {
		c := float64(v) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(n>>16&0xff) + 0.7152*ch(n>>8&0xff) + 0.0722*ch(n&0xff)
}

// contrast is the WCAG contrast ratio of two colours.
func contrast(t *testing.T, a, b string) float64 {
	la, lb := luminance(t, a), luminance(t, b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// tokenOf is the token a value refers to ("var(--petrol)" → "petrol"), or "".
func tokenOf(val string) string {
	if m := varRE.FindStringSubmatch(val); m != nil {
		return strings.TrimPrefix(m[1], "--")
	}
	return ""
}

// borderToken is the colour token in a border or outline value, or "".
func borderToken(val string) string {
	for _, m := range varRE.FindAllStringSubmatch(val, -1) {
		if tok := strings.TrimPrefix(m[1], "--"); !strings.HasPrefix(tok, "space") && !strings.HasPrefix(tok, "radius") {
			return tok
		}
	}
	return ""
}

// Plan 3c §11: WCAG AA over the token pairs app.css actually uses. A rule with a text colour and
// a background is checked as that pair; a text colour alone against every ground it can sit on
// (paper, surface, petrol-tint); a background alone against every text colour that can sit on it
// (ink, ink-muted, petrol). Text needs 4.5:1, or 3:1 when the rule's own size is large (24 px or
// more). Borders and outlines (except the decorative line) need 3:1 against the grounds. Graphics
// (meter fills, the logo) need 3:1 against what is next to them.
func TestCSS_Contrast(t *testing.T) {
	t.Parallel()
	rs := parseCSS(t)
	vars := rootVars(t, rs)
	colour := func(tok string) string {
		v, ok := vars["--"+tok]
		require.True(t, ok, "unknown token %s", tok)
		return v
	}
	grounds := []string{"paper", "surface", "petrol-tint"}
	texts := []string{"ink", "ink-muted", "petrol"}
	checked := 0
	check := func(where, fg, bg string, need float64) {
		checked++
		r := contrast(t, colour(fg), colour(bg))
		assert.GreaterOrEqual(t, r, need, "%s: %s on %s is %.2f:1, needs %.1f:1", where, fg, bg, r, need)
	}
	for _, r := range rs {
		if r.at == "@font-face" || r.has(":root") || strings.Contains(r.at, "forced-colors") {
			continue
		}
		where := strings.Join(r.selectors, ", ") + " " + r.at
		sel := strings.Join(r.selectors, " ")
		fg := tokenOf(r.get("color"))
		bg := tokenOf(r.get("background-color"))
		if bg == "" && !strings.Contains(r.get("background"), "gradient") {
			bg = tokenOf(r.get("background"))
		}
		need := 4.5
		if size := tokenOf(r.get("font-size")); size != "" {
			if px, err := strconv.Atoi(strings.TrimSuffix(vars["--"+size], "px")); err == nil && px >= 24 {
				need = 3
			}
		}
		switch {
		case strings.Contains(sel, "meter"):
			// The track (petrol-tint) is decorative; the fill must stand out from the track.
			if bg == "petrol" {
				check(where+" (meter fill)", "petrol", "petrol-tint", 3)
			}
			continue
		case strings.Contains(sel, "logo"):
			if bg != "" {
				check(where+" (logo)", bg, "surface", 3)
			}
			continue
		}
		switch {
		case fg != "" && bg != "":
			check(where, fg, bg, need)
		case fg != "":
			for _, g := range grounds {
				check(where, fg, g, need)
			}
		case bg != "":
			for _, tx := range texts {
				check(where, tx, bg, need)
			}
		}
		for _, d := range r.decls {
			if !strings.HasPrefix(d[0], "border") && !strings.HasPrefix(d[0], "outline") || d[0] == "border-radius" || d[0] == "outline-offset" {
				continue
			}
			tok := borderToken(d[1])
			if tok == "" || tok == "line" {
				continue
			}
			for _, g := range grounds {
				check(where+" "+d[0], tok, g, 3)
			}
		}
	}
	assert.Greater(t, checked, 50, "the check saw the sheet's pairs")
	// The brand table's promise: surface text on every grade fill and on petrol.
	for _, g := range []string{"grade-a", "grade-b", "grade-c", "grade-f", "grade-t", "petrol"} {
		check("surface on "+g, "surface", g, 4.5)
	}
}

// Plan 3c §11: the focus ring is 2 px petrol with a 2 px offset, on every focusable element, and
// nothing removes it.
func TestCSS_FocusRing(t *testing.T) {
	t.Parallel()
	found := false
	for _, r := range parseCSS(t) {
		if r.has(":focus-visible") && r.at == "" {
			found = true
			assert.Equal(t, "2px solid var(--petrol)", r.get("outline"))
			assert.Equal(t, "2px", r.get("outline-offset"))
		}
		for _, d := range r.decls {
			if strings.HasPrefix(d[0], "outline") && d[0] != "outline-offset" {
				assert.NotRegexp(t, `^(none|0|0px)\b`, d[1], "%v removes the focus ring", r.selectors)
			}
		}
	}
	assert.True(t, found, "a :focus-visible rule")
}

// Plan 3c §11: no motion outside a prefers-reduced-motion block, and the reduce block stops any
// that is added later.
func TestCSS_ReducedMotion(t *testing.T) {
	t.Parallel()
	reduce := false
	for _, r := range parseCSS(t) {
		if strings.Contains(r.at, "prefers-reduced-motion: reduce") {
			reduce = true
			assert.Equal(t, "0s !important", r.get("transition-duration"))
			assert.Equal(t, "0s !important", r.get("animation-duration"))
			assert.Equal(t, "auto !important", r.get("scroll-behavior"))
			continue
		}
		for _, d := range r.decls {
			if strings.HasPrefix(d[0], "transition") || strings.HasPrefix(d[0], "animation") || d[0] == "scroll-behavior" {
				assert.Contains(t, r.at, "prefers-reduced-motion: no-preference", "%v: motion outside a no-preference block", r.selectors)
			}
		}
	}
	assert.True(t, reduce, "a prefers-reduced-motion: reduce block")
}

// touchTargets are the controls that must be at least 44 px high (plan 3c §11). Checkboxes and
// radios get their target from the label (.check); links inside running text are exempt.
var touchTargets = []string{
	"button", ".btn", "select", "summary", ".check", ".brand", ".skip:focus",
	"input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=hidden])",
	".site-nav a", ".account-nav a", ".site-footer nav a",
}

func TestCSS_TouchTargets(t *testing.T) {
	t.Parallel()
	rs := parseCSS(t)
	for _, sel := range touchTargets {
		best := 0
		for _, r := range rs {
			if r.at == "" && r.has(sel) {
				if px, err := strconv.Atoi(strings.TrimSuffix(r.get("min-height"), "px")); err == nil && px > best {
					best = px
				}
			}
		}
		assert.GreaterOrEqual(t, best, 44, "%s: min-height", sel)
	}
}

// Plan 3c §4: the grade and status classes of app.css use the brand table of
// report.GradeToken and report.StatusToken, with surface text.
func TestCSS_GradeMapping(t *testing.T) {
	t.Parallel()
	rs := parseCSS(t)
	find := func(class string) cssRule {
		for _, r := range rs {
			if r.at == "" && r.has(class) {
				return r
			}
		}
		t.Fatalf("no rule for %s", class)
		return cssRule{}
	}
	for _, g := range []string{"A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M", ""} {
		r := find(".grade-" + gradeClass(g))
		assert.Equal(t, "var(--"+report.GradeToken(g)+")", r.get("background-color"), "grade %q", g)
		assert.Equal(t, "var(--surface)", r.get("color"), "grade %q", g)
	}
	for _, s := range []rules.Status{rules.Pass, rules.PQCNonProfile, rules.Interim, rules.Weak, rules.Unknown, rules.NotApplicable} {
		r := find(".status-" + string(s))
		assert.Equal(t, "var(--"+report.StatusToken(s)+")", r.get("background-color"), string(s))
		assert.Equal(t, "var(--surface)", r.get("color"), string(s))
	}
	assert.Equal(t, "var(--grade-f)", find(".r15-warning").get("background-color"), "the R15 browser warning")
	assert.Equal(t, "var(--grade-t)", find(".scan-failed").get("background-color"), "failed scans")
}

// emojiRE finds emoji and pictographs (plan 3c §11, brand: no emoji, only brand SVGs).
var emojiRE = regexp.MustCompile(`[\x{1F000}-\x{1FAFF}\x{2600}-\x{27BF}\x{2B00}-\x{2BFF}\x{FE0F}\x{20E3}\x{1F1E6}-\x{1F1FF}]`)

// Plan 3c §11: no emoji in templates, our scripts and stylesheet, the report templates, or the
// pages as served.
func TestNoEmoji(t *testing.T) {
	t.Parallel()
	vendored := map[string]bool{"htmx.min.js": true, "chart.umd.min.js": true}
	var files []string
	for _, pat := range []string{"templates/*.html"} {
		m, err := fs.Glob(web.Templates, pat)
		require.NoError(t, err)
		for _, n := range m {
			b, err := fs.ReadFile(web.Templates, n)
			require.NoError(t, err)
			assert.Empty(t, emojiRE.FindString(string(b)), n)
			files = append(files, n)
		}
	}
	for _, pat := range []string{"static/*.js", "static/*.css"} {
		m, err := fs.Glob(web.Static, pat)
		require.NoError(t, err)
		for _, n := range m {
			if vendored[path.Base(n)] {
				continue
			}
			b, err := fs.ReadFile(web.Static, n)
			require.NoError(t, err)
			assert.Empty(t, emojiRE.FindString(string(b)), n)
			files = append(files, n)
		}
	}
	reports, err := filepath.Glob(filepath.Join("..", "report", "templates", "*.html"))
	require.NoError(t, err)
	require.NotEmpty(t, reports)
	for _, n := range reports {
		b, err := os.ReadFile(n)
		require.NoError(t, err)
		assert.Empty(t, emojiRE.FindString(string(b)), n)
	}
	assert.Greater(t, len(files), 20)
	for name, page := range servedPages(t) {
		assert.Empty(t, emojiRE.FindString(page), name)
	}
	assert.NotEmpty(t, emojiRE.FindString("Scan ✅"), "the pattern finds emoji")
}

// servedPages renders a set of pages in both modes for the whole-page checks.
func servedPages(t *testing.T) map[string]string {
	t.Helper()
	pages := map[string]string{}
	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	sc := in.login(testAdminToken)
	id := seedTLSWithChains(t, in, rules.CNSA2)
	for _, p := range []string{"/", "/admin", "/admin/audit", "/history", "/nope", "/scans/" + id, "/downloads", "/admin/api"} {
		pages["internal "+p] = body(t, in.do(req{path: p, cookies: []*http.Cookie{sc}}))
	}
	anon := newUploadServer(t)
	pages["internal login"] = body(t, anon.do(req{path: "/login"}))
	field, cookies := anon.formCSRF("/login", req{})
	pages["internal login error"] = body(t, anon.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {"qssl_wrong"}}, cookies: cookies}))
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	pages["public /"] = body(t, pub.do(req{path: "/"}))
	pages["public /nope"] = body(t, pub.do(req{path: "/nope"}))
	return pages
}

// Plan 3c §4: the partials open and close their elements, so every page's tags balance.
func TestPages_TagsBalance(t *testing.T) {
	t.Parallel()
	for name, page := range servedPages(t) {
		if err := tagsBalance(page); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	assert.Error(t, tagsBalance("<div><section></div>"))
	assert.NoError(t, tagsBalance("<div><br><input></div>"))
}

var balanceTagRE = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9]*)[^>]*?(/?)>`)

// voidElements have no end tag.
var voidElements = map[string]bool{"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
	"img": true, "input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true}

func tagsBalance(page string) error {
	// Text inside script, textarea and pre never holds markup on our pages; comments are dropped.
	page = regexp.MustCompile(`(?s)<!--.*?-->`).ReplaceAllString(page, "")
	var stack []string
	for _, m := range balanceTagRE.FindAllStringSubmatch(page, -1) {
		name := strings.ToLower(m[2])
		if voidElements[name] || m[3] == "/" {
			continue
		}
		if m[1] == "" {
			stack = append(stack, name)
			continue
		}
		if len(stack) == 0 || stack[len(stack)-1] != name {
			return fmt.Errorf("</%s> closes %v", name, stack)
		}
		stack = stack[:len(stack)-1]
	}
	if len(stack) > 0 {
		return fmt.Errorf("unclosed %v", stack)
	}
	return nil
}
