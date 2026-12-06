package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/web"
)

var (
	// The elements whose text is a heading, a control name or a column name (plan 3c §11).
	sentenceRE   = regexp.MustCompile(`(?s)<(h[1-4]|button|label|legend|summary|caption|th)\b[^>]*>(.*?)</(?:h[1-4]|button|label|legend|summary|caption|th)>`)
	navBlockRE   = regexp.MustCompile(`(?s)<nav\b[^>]*>(.*?)</nav>`)
	linkTextRE   = regexp.MustCompile(`(?s)<a\b[^>]*>(.*?)</a>`)
	untrustedRE  = regexp.MustCompile(`(?s)<bdi\b.*?</bdi>|<code\b.*?</code>|<pre\b.*?</pre>|<(span|div|td|dd|h1)\b[^>]*class="[^"]*\bmono\b[^"]*"[^>]*>.*?</(span|div|td|dd|h1)>`)
	scriptBodyRE = regexp.MustCompile(`(?s)<script\b.*?</script>|<style\b.*?</style>|<option\b.*?</option>`)
	anyTagRE     = regexp.MustCompile(`<[^>]*>`)
	headerRE     = regexp.MustCompile(`(?s)<header\b.*?</header>`)
	footerRE     = regexp.MustCompile(`(?s)<footer\b.*?</footer>`)
)

// visibleText is the text of a piece of a page without tags, scripts, option lists and values
// we do not write ourselves (bdi, code and mono spans hold host names, algorithms and data).
func visibleText(s string) string {
	s = scriptBodyRE.ReplaceAllString(s, " ")
	s = untrustedRE.ReplaceAllString(s, " ")
	s = anyTagRE.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(html.UnescapeString(s)), " ")
}

// properWords may be capitalised inside a sentence-case label. Words written in capitals only
// (TLS, NIST, SHA-256) and words after a full stop or colon are allowed too.
var properWords = map[string]bool{
	"QuantumSSL": true, "OpenAPI": true, "Markdown": true, "Chrome": true, "Linux": true, "PowerShell": true,
	"Windows": true, "Letter": true, "Plex": true, "January": true, "February": true, "March": true, "April": true,
	"May": true, "June": true, "July": true, "August": true, "September": true, "October": true, "November": true,
	"December": true, "Root": true, "Program": true, "Store": true,
}

// sentenceCaseProblems lists the labels of a piece of a page that are not in sentence case.
func sentenceCaseProblems(piece string) []string {
	var texts []string
	for _, m := range sentenceRE.FindAllStringSubmatch(piece, -1) {
		texts = append(texts, m[2])
	}
	for _, nav := range navBlockRE.FindAllStringSubmatch(piece, -1) {
		for _, a := range linkTextRE.FindAllStringSubmatch(nav[1], -1) {
			texts = append(texts, a[1])
		}
	}
	var bad []string
	for _, raw := range texts {
		words := strings.Fields(visibleText(raw))
		for i, w := range words {
			word := strings.Trim(w, `.,:;()"'?`)
			r := []rune(word)
			if len(r) == 0 || !unicode.IsLetter(r[0]) {
				continue
			}
			if i == 0 {
				if !unicode.IsUpper(r[0]) {
					bad = append(bad, strings.Join(words, " ")+": starts in lower case")
				}
				continue
			}
			first, _, _ := strings.Cut(word, "-")
			if !unicode.IsUpper(r[0]) || properWords[word] || strings.ToUpper(word) == word || (len(first) > 1 && strings.ToUpper(first) == first) {
				continue
			}
			if p := words[i-1]; strings.HasSuffix(p, ".") || strings.HasSuffix(p, ":") {
				continue
			}
			bad = append(bad, strings.Join(words, " ")+": "+word)
		}
	}
	return bad
}

// voiceProblems lists the brand-voice slips in our own words (docs/brand/README.md, Voice).
func voiceProblems(page string) []string {
	text := visibleText(page)
	var bad []string
	if strings.Contains(text, "!") {
		bad = append(bad, "exclamation mark")
	}
	lower := strings.ToLower(text)
	for _, w := range []string{"quantum-proof", "quantum-safe", "unbreakable", "military-grade", "oops", "hurry", "act now", "days left"} {
		if strings.Contains(lower, w) {
			bad = append(bad, w)
		}
	}
	return bad
}

// Plan 3c §11: sentence case in headings, buttons, labels, legends, summaries, captions, column
// headings and navigation links. The header and footer of every page, and the pages restyled so
// far, in full.
func TestSentenceCase(t *testing.T) {
	t.Parallel()
	pages := servedPages(t)
	for name, page := range pages {
		for _, piece := range append(headerRE.FindAllString(page, -1), footerRE.FindAllString(page, -1)...) {
			assert.Empty(t, sentenceCaseProblems(piece), name)
		}
	}
	for _, name := range restyledPages {
		page, ok := pages[name]
		require.True(t, ok, name)
		assert.Empty(t, sentenceCaseProblems(page), name)
	}
	assert.NotEmpty(t, sentenceCaseProblems(`<h2>Scan A Host</h2>`), "the check finds title case")
	assert.NotEmpty(t, sentenceCaseProblems(`<button>scan</button>`))
	assert.Empty(t, sentenceCaseProblems(`<h2>Grade against CNSA 2.0 and NIST for <bdi>Example Host</bdi></h2>`))
	assert.Empty(t, sentenceCaseProblems(`<h2>What an ML-DSA-only client gets</h2>`), "an acronym with a suffix")
	assert.NotEmpty(t, sentenceCaseProblems(`<h2>What A-Only client</h2>`))
}

// restyledPages are the served pages whose every label is checked (plan 3c §16: each step adds
// the pages it restyles).
var restyledPages = []string{"internal login", "internal login error", "internal /nope", "public /nope", "internal /", "public /"}

// Plan 3c §11: no exclamation marks and none of the words the brand avoids, on every page.
func TestBrandVoice(t *testing.T) {
	t.Parallel()
	for name, page := range servedPages(t) {
		assert.Empty(t, voiceProblems(page), name)
	}
	assert.NotEmpty(t, voiceProblems(`<p>Act now!</p>`))
	assert.Empty(t, voiceProblems(`<p>Host <bdi>wow!</bdi></p>`), "values we did not write are skipped")
}

// Plan 3c §6.1: the main navigation marks the current page, links History only in internal
// mode, and gives way to the compact scan form on TLS result pages.
func TestHeader_Navigation(t *testing.T) {
	t.Parallel()
	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	sc := in.login(testAdminToken)
	get := func(ts *testServer, p string, cookies ...*http.Cookie) string {
		resp := ts.do(req{path: p, cookies: cookies})
		require.Equal(t, http.StatusOK, resp.StatusCode, p)
		return body(t, resp)
	}
	home := get(in, "/", sc)
	assert.Contains(t, home, `<a href="/#scan" aria-current="page">Scan a host</a>`)
	assert.Contains(t, home, `<a href="/history">History</a>`)
	assert.Contains(t, home, `<a href="/admin">Administration</a>`)
	assert.Contains(t, home, `<nav aria-label="Footer"><a href="/api/docs">API</a><a href="/downloads">Downloads</a></nav>`)
	assert.Contains(t, home, `<p>QuantumSSL is an independent personal project. Grades are advisory output, not a compliance certification.</p>`)
	assert.NotContains(t, home, "No analytics", "G50")
	assert.Equal(t, 1, strings.Count(home, `aria-current="page"`))
	assert.NotContains(t, home, `class="header-scan"`, "the home page keeps the navigation")
	assert.Contains(t, get(in, "/history", sc), `<a href="/history" aria-current="page">History</a>`)

	id := seedTLSWithChains(t, in, rules.CNSA2)
	result := get(in, "/scans/"+id, sc)
	form := regexp.MustCompile(`(?s)<form class="header-scan" method="post" action="/scans" role="search" aria-label="Scan another host">.*?</form>`).FindString(result)
	require.NotEmpty(t, form, "the TLS result header has the compact scan form")
	assert.Contains(t, form, `<input type="hidden" name="csrf" value="`)
	assert.Contains(t, form, `<input id="header-host" name="host" class="mono" required maxlength="253"`)
	assert.Contains(t, form, `<button type="submit" class="btn-secondary">Scan</button>`)
	assert.NotContains(t, result, `<nav class="site-nav"`, "the form takes the navigation's place")
	assert.Contains(t, result, `<a href="/admin">Administration</a>`, "the account navigation stays")
	checkPage(t, "TLS result", result)

	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	page := get(pub, "/")
	assert.NotContains(t, page, `href="/history"`, "no history link in public mode")
	assert.NotContains(t, page, `aria-label="Account"`, "no account navigation for public visitors")
	resp := pub.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")})
	cert := body(t, resp)
	assert.Contains(t, cert, `<a href="/#cert" aria-current="page">Grade a certificate</a>`)
	assert.NotContains(t, cert, `class="header-scan"`, "certificate results keep the navigation")
}

// Plan 3c §6.8, §7: the login page shows a wrong token next to the field (401 as before, the
// token never echoed); error pages have a sentence-case title and a way home.
func TestLoginAndErrorPages(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	page := body(t, ts.do(req{path: "/login"}))
	checkPage(t, "login", page)
	assert.Contains(t, page, `<button type="submit" class="btn-primary">Log in</button>`)
	assert.NotContains(t, page, `aria-invalid`)

	field, cookies := ts.formCSRF("/login", req{})
	resp := ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {"qssl_wrong-<b>"}}, cookies: cookies})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	page = body(t, resp)
	checkPage(t, "login error", page)
	assert.Contains(t, page, `<input id="token" name="token" type="password" class="mono" autocomplete="off" required maxlength="512" aria-invalid="true" aria-describedby="token-error">`)
	assert.Contains(t, page, `<p id="token-error" class="field-error">The token is not valid.</p>`)
	assert.Contains(t, page, `<li><a href="#token">The token is not valid.</a></li>`, "the summary links to the field")
	assert.NotContains(t, page, "qssl_wrong", "the token is never echoed")

	resp = ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {"stale"}, "token": {"x"}}, cookies: cookies})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, body(t, resp), `<div class="notice notice-error" role="alert"><div><p>`, "an expired form is a notice, not a field error")

	for _, mode := range []string{"internal", "public"} {
		ts := newTestServer(t, "QUANTUMSSL_MODE", mode)
		resp := ts.do(req{path: "/nope", headers: bearer(testOpsToken)})
		assert.Equal(t, http.StatusNotFound, resp.StatusCode)
		page := body(t, resp)
		checkPage(t, "404 "+mode, page)
		assert.Contains(t, page, "<title>Not found | QuantumSSL</title>")
		assert.Contains(t, page, "<h1>Not found</h1>")
		assert.Contains(t, page, `<a class="btn btn-secondary" href="/">Go to the home page</a>`)
	}
	assert.Equal(t, "Too many requests", sentenceCase(http.StatusText(http.StatusTooManyRequests)))
	assert.Equal(t, "", sentenceCase(""))
}

// Plan 3c §5.1: the home page takes its weights and grade scale from rating.yaml, offers exactly
// the configured ports, keeps "Do not keep" to public mode, and fills in the host only from a
// valid host name.
func TestHomePage_Mockup(t *testing.T) {
	t.Parallel()
	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com", "QUANTUMSSL_ALLOWED_PORTS", "8443,443,993")
	page := body(t, in.do(req{path: "/", headers: bearer(testOpsToken)}))
	w := in.s.eng().Rating.Config().Weights
	largest := max(w.KeyExchange, w.Protocol, w.Cipher, w.Authentication)
	for name, pct := range map[string]int{"Key exchange": w.KeyExchange, "Protocol": w.Protocol, "Cipher": w.Cipher, "Authentication": w.Authentication} {
		// The largest weight's bar is full, the others in proportion (owner's first-look review, f).
		assert.Contains(t, page, fmt.Sprintf(`<dt>%s</dt><dd><meter min="0" max="%d" value="%d" aria-hidden="true">%d%%</meter></dd><dd class="mono">%d%%</dd>`, name, largest, pct, pct, pct), name)
	}
	assert.Less(t, strings.Index(page, "<dt>Key exchange</dt>"), strings.Index(page, "<dt>Authentication</dt>"), "largest weight first")
	scale := regexp.MustCompile(`(?s)<ul class="grade-scale plain-list" aria-label="Grade scale">(.*?)</ul>`).FindStringSubmatch(page)
	require.NotNil(t, scale)
	var grades []string
	for _, m := range regexp.MustCompile(`class="chip chip-grade grade-[A-Za-z]+">([^<]+)<`).FindAllStringSubmatch(scale[1], -1) {
		grades = append(grades, html.UnescapeString(m[1]))
	}
	assert.Equal(t, append(append([]string{}, in.s.eng().Rating.Config().Grades.Order...), "T", "M"), grades)
	sel := regexp.MustCompile(`<select id="port" name="port" class="mono input-large">(.*?)</select>`).FindStringSubmatch(page)
	require.NotNil(t, sel)
	var want []string
	for _, p := range in.s.cfg.Policy.Ports() {
		if p == 443 {
			want = append(want, "<option selected>443</option>")
		} else {
			want = append(want, fmt.Sprintf("<option>%d</option>", p))
		}
	}
	assert.Contains(t, want, "<option>8443</option>")
	assert.Equal(t, want, regexp.MustCompile(`<option[^>]*>\d+</option>`).FindAllString(sel[1], -1), "exactly the configured ports, 443 selected")
	assert.NotContains(t, page, "donotkeep", "internal mode has no \"Do not keep\"")
	assert.Contains(t, page, "Only hosts on this server's allowed list can be scanned.")
	// The next four deadlines, then all of them in a disclosure (owner's first-look review, i).
	all := len(in.s.eng().Rules.Deadlines())
	lists := regexp.MustCompile(`(?s)<ol class="deadline-list">(.*?)</ol>`).FindAllStringSubmatch(page, -1)
	require.Len(t, lists, 2)
	assert.Equal(t, 4, strings.Count(lists[0][1], "<li"), "four upcoming deadlines")
	assert.True(t, strings.HasPrefix(lists[0][1], `<li class="next"><span class="label-next">Next deadline</span>`))
	assert.Equal(t, all, strings.Count(lists[1][1], "<li"), "every deadline in the disclosure")
	assert.Contains(t, page, fmt.Sprintf("<summary>Show all %d deadlines</summary>", all))
	assert.Equal(t, 2, strings.Count(page, `class="next"`))
	assert.Contains(t, page, `<p class="meta">Counted from today, 5 December 2026</p>`)

	for q, want := range map[string]string{
		"www.example.com":       `value="www.example.com"`,
		"WWW.Example.COM.":      `value="www.example.com"`,
		"8.8.8.8":               "",
		`a"><script>x</script>`: "",
		"bad host":              "",
	} {
		page := body(t, in.do(req{path: "/?host=" + url.QueryEscape(q), headers: bearer(testOpsToken)}))
		host := regexp.MustCompile(`<input id="host"[^>]*>`).FindString(page)
		if want == "" {
			assert.NotContains(t, host, "value=", q)
		} else {
			assert.Contains(t, host, want, q)
		}
		assert.NotContains(t, page, "<script>x", q)
	}

	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_CACHE_TTL", "30m")
	page = body(t, pub.do(req{path: "/"}))
	assert.Contains(t, page, `<input type="checkbox" id="donotkeep" name="donotkeep" value="on" aria-describedby="donotkeep-help">Do not keep this result</label>`)
	assert.Contains(t, page, "A result less than 30 minutes old is shown again; use Scan again on the result for a new one.")
	assert.Contains(t, page, "<h2 id=\"h-recent\">Your recent scans</h2>")
	assert.Equal(t, "1 hour", durationWords(time.Hour))
	assert.Equal(t, "2 hours", durationWords(2*time.Hour))
	assert.Equal(t, "90 minutes", durationWords(90*time.Minute))
}

// chipTextRE finds every badge and chip and the first text inside it.
var chipTextRE = regexp.MustCompile(`<(?:span|div) class="(?:chip|badge)[^"]*">((?:\s*<span[^>]*>)*)([^<]*)`)

// inOrder asserts that the markers appear in the page in this order.
func inOrder(t *testing.T, name, page string, markers ...string) {
	t.Helper()
	last := -1
	for _, m := range markers {
		i := strings.Index(page, m)
		if !assert.GreaterOrEqual(t, i, 0, "%s: %s missing", name, m) {
			continue
		}
		assert.Greater(t, i, last, "%s: %s out of order", name, m)
		last = i
	}
}

// Plan 3c §5.2, §5.3: the result pages follow the mockups' order, split the findings into those to
// act on and the passing ones, show every grade and status as text, and offer the actions that
// apply.
func TestResultPages_Mockup(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	id := seedTLSWithChains(t, ts, rules.CNSA2)
	page := body(t, ts.do(req{path: "/scans/" + id, headers: bearer(testOpsToken)}))
	checkPage(t, "TLS result", page)
	inOrder(t, "TLS", page, `<nav class="breadcrumb"`, `<h1 class="heading-mono">`, `id="result-actions"`, `aria-label="Grade"`,
		`id="h-cat"`, `id="h-check"`, `id="h-find"`, `id="h-chain"`, `id="h-tls"`)
	assert.Contains(t, page, `<button type="submit" class="btn-primary">Scan again</button>`)
	assert.Equal(t, 1, strings.Count(page, `btn-primary`), "one primary button")
	assert.Contains(t, page, `<form class="report-links" method="get" action="/scans/`+id+`/report">`)
	assert.Contains(t, page, `<a id="permalink" class="mono" href="/scans/`+id+`">/scans/`+id+`</a>`)
	assert.Contains(t, page, `<script src="/static/copy.js" defer></script>`)

	sc, err := ts.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	var rep report.Report
	require.NoError(t, json.Unmarshal(sc.ResultJSON, &rep))
	act, pass := 0, 0
	for _, f := range rep.Items[0].Result.Findings {
		if f.Status == rules.Pass {
			pass++
		} else {
			act++
		}
	}
	assert.Contains(t, page, fmt.Sprintf(`<p class="meta">%d to act on, %d passing</p>`, act, pass))
	if pass > 0 {
		assert.Contains(t, page, fmt.Sprintf(`<summary>Show passing items (%d)</summary>`, pass))
	}
	assert.Empty(t, sentenceCaseProblems(page), "TLS result labels")

	// Owner's first-look review (b, c): findings as stacked rows, no table and no empty detail;
	// the checklist without the plan; the plan as its own section after the findings.
	find := page[strings.Index(page, `id="h-find"`):]
	find = find[:strings.Index(find, "</section>")]
	assert.Contains(t, find, `<ol class="plain-list finding-list" aria-label="Findings to act on">`)
	assert.NotContains(t, find, "<table")
	assert.NotContains(t, page, `<p class="finding-detail"></p>`)
	check := page[strings.Index(page, `class="rows checklist"`):]
	check = check[:strings.Index(check, "</ol>")]
	assert.NotContains(t, check, "POA&amp;M")
	if strings.Contains(page, `id="h-plan"`) {
		inOrder(t, "plan", page, `id="h-find"`, `id="h-plan"`, "<h3>Proposed path</h3>", "<strong>Interim option:</strong>")
	}
	r15 := body(t, ts.do(req{path: "/scans/" + seedTLSWithChains(t, ts, rules.NIST), headers: bearer(testOpsToken)}))
	assert.Contains(t, r15+page, `<h2 id="h-plan">Mitigation plan</h2>`, "a result with weak findings has a plan")

	for name, p := range map[string]string{"TLS": page} {
		chips := chipTextRE.FindAllStringSubmatch(p, -1)
		require.NotEmpty(t, chips, name)
		for _, c := range chips {
			assert.NotEmpty(t, strings.TrimSpace(c[2]), "%s: a badge or chip without text: %s", name, c[0])
		}
	}

	// A saved upload: the certificate layout, the report control, no rescan, the scan link for the
	// leaf's DNS name.
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	resp := pub.formUpload(mpPart{name: "file", filename: "chain.pem", data: fixtureBytes(t, "mldsa87.pem")}, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	saved := body(t, pub.do(req{path: resp.Header.Get("Location")}))
	checkPage(t, "saved upload", saved)
	inOrder(t, "certificate", saved, `aria-label="Grade"`, `id="h-chain"`, `id="h-check"`, `id="h-cat"`, `id="h-next"`)
	assert.NotContains(t, saved, `id="h-find"`, "nothing to act on: only the next-step card (owner's first-look review)")
	assert.Contains(t, saved, `class="report-links"`)
	assert.NotContains(t, saved, "/rescan")
	assert.Contains(t, saved, `<a class="btn btn-primary" href="/?host=mldsa87.quantumssl.test#scan">Scan mldsa87.quantumssl.test:443</a>`)
	assert.Contains(t, saved, "This is a certificate-only grade.")
	assert.Contains(t, saved, `<a href="/#cert" aria-current="page">Grade a certificate</a>`)
	assert.Empty(t, sentenceCaseProblems(saved), "certificate result labels")
	for _, c := range chipTextRE.FindAllStringSubmatch(saved, -1) {
		assert.NotEmpty(t, strings.TrimSpace(c[2]), "a badge or chip without text: %s", c[0])
	}

	// An unsaved upload: the notice, a way back to the form, no report control.
	unsaved := body(t, pub.formUpload(mpPart{name: "file", filename: "chain.pem", data: fixtureBytes(t, "mldsa87.pem")}))
	checkPage(t, "unsaved upload", unsaved)
	assert.Contains(t, unsaved, `This result is not stored. It is gone when you leave this page. To keep it, <a href="/#cert">grade the file again</a> with Create a shareable link ticked.`)
	assert.Contains(t, unsaved, `<p class="meta">3 certificates. Graded against NIST.`)
	assert.NotContains(t, unsaved, `class="report-links"`)
	assert.NotContains(t, unsaved, `id="permalink"`)

}

// Plan 3c §9 item 7: the certificate result offers a scan only for a DNS name of the leaf, never
// for a wildcard or an address, and names the leaf by its first SAN.
func TestResultExtras_ScanHost(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		sans       []string
		host, name string
	}{
		{[]string{"*.example.com", "203.0.113.1", "WWW.Example.com"}, "www.example.com", "*.example.com"},
		{[]string{"*.example.com", "203.0.113.1"}, "", "*.example.com"},
		{nil, "", "CN=leaf"},
	} {
		v := &resultView{Certificate: true}
		row := report.CertRow{Subject: "CN=leaf"}
		for _, s := range c.sans {
			row.SANs = append(row.SANs, report.NewHostName(s))
		}
		v.Sec.Chain = []report.CertRow{row}
		resultExtras(v)
		assert.Equal(t, c.host, v.ScanHost, c.sans)
		assert.Equal(t, c.name, v.LeafName, c.sans)
		assert.Equal(t, 1, v.CertCount)
	}
}

// Plan 3c §3.4 (G53): copy.js adds the button only with the clipboard API, copies only a
// permalink of the expected shape, and uses no HTML sinks.
func TestStatic_CopyJS(t *testing.T) {
	t.Parallel()
	b, err := fs.ReadFile(web.Static, "static/copy.js")
	require.NoError(t, err)
	src := string(b)
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "eval", "Function(", "document.write", "fetch(", "XMLHttpRequest", "sendBeacon", `setAttribute("style"`} {
		assert.NotContains(t, src, banned)
	}
	assert.Contains(t, src, `/^\/scans\/[a-z2-7]{26}$/`, "only a permalink is copied")
	assert.Contains(t, src, "navigator.clipboard.writeText")
	assert.Contains(t, src, `typeof navigator.clipboard.writeText !== "function"`, "no button without the clipboard API")
}

// Owner's first-look review (e): the red Chrome warning only when R15 or CI-CHROME-P256 changed the
// grade, worded from the browser-trust finding; the engine's "Note:" notes become callouts.
func TestResultExtras_ChromeAndNotes(t *testing.T) {
	t.Parallel()
	detail := report.Text{{S: "Chrome blocks chains … from 15 March 2027."}}
	v := &resultView{}
	v.Sec.Rules = []report.RuleRow{{ID: "R7", Reason: report.Text{{S: "other"}}}, {ID: "R15", Reason: report.Text{{S: "A CA has a P-256 key"}}}}
	v.Sec.Findings = []report.FindingRow{{StatusID: "WEAK", Category: rules.CategoryName("browser_trust"), Detail: detail}}
	resultExtras(v)
	assert.Equal(t, detail, v.Chrome)

	v = &resultView{Res: &rating.Result{Notes: []string{"Note: an ECDSA P-256 CA key is in this chain.", "Not assessed: x."}}}
	v.Sec.Notes = []report.Text{{{S: "An ECDSA P-256 CA key is in this chain."}}, {{S: "Not assessed: x."}}}
	v.Sec.Rules = []report.RuleRow{{ID: "R9"}}
	resultExtras(v)
	assert.Empty(t, v.Chrome, "no R15 cap, no Chrome warning")
	assert.Equal(t, []report.Text{{{S: "An ECDSA P-256 CA key is in this chain."}}}, v.Callouts)
	assert.Equal(t, []report.Text{{{S: "Not assessed: x."}}}, v.OtherNotes)
}

// Owner's first-look review (d): no internal references on any page, in either mode: no
// decision numbers, no repository paths; the guides are cited by name.
func TestPages_NoInternalReferences(t *testing.T) {
	t.Parallel()
	for name, page := range servedPages(t) {
		assert.Empty(t, internalRefsIn(page, 3), name)
	}
}

// Owner's final review (1): the history table links the target, has no link column, names the kind
// in words, shows "Not graded" for ungraded rows, and has the SNI and STARTTLS column only when a
// row has one.
func TestHistory_TableColumns(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	done := ts.putScan(ts.clock.Now(), store.StatusDone, nil)
	ts.putScan(ts.clock.Now(), store.StatusQueued, func(s *store.Scan) { s.Kind = "cert"; s.Target = "certificate" })
	page := body(t, ts.do(req{path: "/history", headers: bearer(testOpsToken)}))
	checkPage(t, "history", page)
	assert.NotContains(t, page, `<th scope="col">Link</th>`)
	assert.NotContains(t, page, "SNI and STARTTLS", "no row has an SNI or STARTTLS")
	assert.Contains(t, page, `<td class="mono"><a href="/scans/`+done.ID+`"><bdi>host.example</bdi>:443</a></td>`)
	assert.Contains(t, page, `<td class="nowrap">TLS</td>`)
	assert.Contains(t, page, `<td class="nowrap">Certificate</td>`)
	assert.Contains(t, page, `<span class="meta">Not graded</span>`)
	ts.putScan(ts.clock.Now(), store.StatusDone, func(s *store.Scan) { s.SNI = "www.host.example" })
	assert.Contains(t, body(t, ts.do(req{path: "/history", headers: bearer(testOpsToken)})), `<th scope="col">SNI and STARTTLS</th>`)
}
