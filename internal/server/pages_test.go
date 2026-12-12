package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
	"github.com/nekoyokoshima/quantumssl/web"
)

// htmxSHA256 is the vendored web/static/htmx.min.js from htmx.org 2.0.11 (D-098).
const htmxSHA256 = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"

func TestStatic_HtmxIsTheVendoredFile(t *testing.T) {
	t.Parallel()
	b, err := fs.ReadFile(web.Static, "static/htmx.min.js")
	require.NoError(t, err)
	sum := sha256.Sum256(b)
	assert.Equal(t, htmxSHA256, hex.EncodeToString(sum[:]))
	lic, err := fs.ReadFile(web.Static, "static/htmx.LICENSE")
	require.NoError(t, err)
	assert.Contains(t, string(lic), "Zero-Clause BSD")
}

// Plan §13: recent.js builds the list with createElement and textContent only.
func TestStatic_RecentJSUsesNoHTMLSinks(t *testing.T) {
	t.Parallel()
	b, err := fs.ReadFile(web.Static, "static/recent.js")
	require.NoError(t, err)
	src := string(b)
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "eval", "Function(", "document.write", "fetch(", "XMLHttpRequest", "sendBeacon"} {
		assert.NotContains(t, src, banned)
	}
	assert.Contains(t, src, "createElement")
	assert.Contains(t, src, "textContent")
	assert.Contains(t, src, "/^[a-z2-7]{26}$/", "IDs are checked before a link is built")
	// Plan 3c §3.4: classes come from the script's fixed map, never from storage.
	assert.Contains(t, src, "Object.prototype.hasOwnProperty.call(GRADE_CLASS, x.grade)")
	assert.NotContains(t, src, `setAttribute("style"`)
	assert.NotContains(t, src, `setAttribute("class"`)
	for _, m := range regexp.MustCompile(`\.className = ([^;]+);`).FindAllStringSubmatch(src, -1) {
		if strings.Contains(m[1], "GRADE_CLASS") {
			assert.Equal(t, `"chip chip-grade " + (grade ? GRADE_CLASS[grade] : "grade-none")`, m[1], "a class not from the map")
		} else {
			assert.Regexp(t, `^"[a-z -]+"$`, m[1])
		}
	}
}

var (
	labelForRE = regexp.MustCompile(`<label for="([^"]+)"`)
	inputIDRE  = regexp.MustCompile(`<(?:input|select)[^>]* id="([^"]+)"`)
	scriptRE   = regexp.MustCompile(`<script[^>]*>`)
	// Plan 3c §11: landmarks, the skip link and the heading order.
	focusableRE = regexp.MustCompile(`<(a|button|select|textarea|summary|input)\b[^>]*>`)
	navTagRE    = regexp.MustCompile(`<nav\b[^>]*>`)
	headingRE   = regexp.MustCompile(`<h([1-6])\b`)
)

// checkPage applies the rules every page follows: the htmx config meta, external scripts only,
// lang, a main landmark, a title, the viewport meta, and a label for every visible control.
func checkPage(t *testing.T, name, page string) {
	t.Helper()
	assert.Contains(t, page, `<html lang="en">`, name)
	assert.Contains(t, page, `<main id="main">`, name)
	assert.Contains(t, page, `name="viewport"`, name)
	assert.Contains(t, page, `<meta name="htmx-config" content='{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"selfRequestsOnly":true,"historyCacheSize":0,"refreshOnHistoryMiss":true}'>`, name)
	assert.Contains(t, page, `href="#main">Skip to content</a>`, name)
	for _, s := range scriptRE.FindAllString(page, -1) {
		assert.Contains(t, s, ` src="/static/`, "%s: only external, same-origin scripts: %s", name, s)
	}
	labels := map[string]bool{}
	for _, m := range labelForRE.FindAllStringSubmatch(page, -1) {
		labels[m[1]] = true
	}
	for _, m := range inputIDRE.FindAllStringSubmatch(page, -1) {
		assert.True(t, labels[m[1]], "%s: control #%s has no label", name, m[1])
	}
	for _, tag := range []string{"<header", "<main", "<footer"} {
		assert.Equal(t, 1, strings.Count(page, tag), "%s: one %s> landmark", name, tag)
	}
	if _, after, ok := strings.Cut(page, "<body>"); assert.True(t, ok, name) {
		for _, m := range focusableRE.FindAllString(after, -1) {
			if strings.Contains(m, `type="hidden"`) {
				continue
			}
			assert.Equal(t, `<a class="skip" href="#main">`, m, "%s: the skip link is the first focusable element", name)
			break
		}
	}
	for _, m := range navTagRE.FindAllString(page, -1) {
		assert.Regexp(t, `aria-label(ledby)?=`, m, "%s: every nav is labelled: %s", name, m)
	}
	prev := 0
	for i, m := range headingRE.FindAllStringSubmatch(page, -1) {
		level := int(m[1][0] - '0')
		if i == 0 {
			assert.Equal(t, 1, level, "%s: the first heading is h1", name)
		} else {
			assert.LessOrEqual(t, level, prev+1, "%s: heading h%d after h%d skips a level", name, level, prev)
		}
		prev = level
	}
}

// seedTLSWithChains stores a done TLS scan graded from a probe result with two distinct chains
// and a "same as" view, as a portal scan would be (pages render only what was stored).
func seedTLSWithChains(t *testing.T, ts *testServer, profile rules.Profile) string {
	t.Helper()
	mldsa := mustBundle(t, "mldsa87.pem").DER
	p384 := mustBundle(t, "p384.pem").DER
	scan := &tlsprobe.Result{
		Target: "www.example.com:443", Address: "8.8.8.8:443",
		Protocols: []tlsprobe.Protocol{{ID: "tls1.3", Supported: true}},
		Groups:    []tlsprobe.Group{{Code: 0x0202, Name: "MLKEM1024", Via: "hrr", Recognised: true}},
		Suites: []tlsprobe.ProtocolSuites{{Protocol: "tls1.3", Suites: []tlsprobe.SuiteInfo{
			{Code: 0x1302, Name: "TLS_AES_256_GCM_SHA384", Kex: "tls13", Cipher: "AES-256-GCM"}}}},
		Chain: mldsa,
		Chains: []tlsprobe.CollectedChain{
			{Kind: tlsprobe.ChainMLDSA, Source: "ml-dsa probe", Chain: mldsa},
			{Kind: tlsprobe.ChainBrowser, Source: "chrome probe", Chain: p384},
			{Kind: tlsprobe.ChainClassical, Source: "classical probe", Chain: p384, SameAs: tlsprobe.ChainBrowser},
		},
	}
	j := &job{target: "www.example.com", port: 443, profile: string(profile), submittedBy: "admin"}
	o, err := ts.s.grade(context.Background(), j, scan)
	require.NoError(t, err)
	sc := &store.Scan{Kind: "tls", Target: "www.example.com", Port: 443, Profile: string(profile), Source: "portal",
		SubmittedBy: "admin", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(), Listed: true}
	require.NoError(t, ts.db.SaveDone(context.Background(), sc, o))
	return sc.ID
}

func mustBundle(t *testing.T, name string) *certs.Bundle {
	t.Helper()
	b, err := certs.ParseBytes(name, fixtureBytes(t, name), certs.ParseOptions{MaxBytes: certs.CLIMaxBytes, MaxCerts: certs.CLIMaxCerts})
	require.NoError(t, err)
	return b
}

// The result page (owner's step 7 list): grade, baseline, "if trusted" as text; categories as
// <meter> plus text; caps with reason and source; the six-action checklist; findings with
// deadlines and days remaining; the chain and "Also served"; "revocation not checked".
func TestResultPage_TLS(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	id := seedTLSWithChains(t, ts, rules.CNSA2)
	sc, err := ts.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	page := body(t, ts.do(req{path: "/scans/" + id, headers: bearer(testOpsToken)}))
	checkPage(t, "result", page)
	var rep report.Report
	require.NoError(t, json.Unmarshal(sc.ResultJSON, &rep))
	res := rep.Items[0].Result
	require.NotNil(t, res)

	assert.Contains(t, page, `<span class="badge-letter">`+template.HTMLEscapeString(res.Grade)+`</span>`, "the grade as text")
	assert.Contains(t, page, "<dt>If trusted</dt><dd>"+template.HTMLEscapeString(res.IfTrustedGrade)+"</dd>")
	assert.Contains(t, page, res.Baseline.Label)
	assert.Contains(t, page, res.Baseline.Caveat)
	for _, c := range res.Categories {
		assert.Contains(t, page, fmt.Sprintf(`<li><span>%s</span><meter min="0" max="100" value="%d" aria-hidden="true">%s</meter><span class="mono">%s <span class="meta">&#215; %d%%</span></span>`,
			rules.CategoryName(c.Name), c.Score/100, c.Points(), c.Points(), c.Weight))
	}
	require.Len(t, res.Checklist, 6)
	assert.Equal(t, 6, strings.Count(page[strings.Index(page, `class="rows checklist"`):strings.Index(page, `id="h-find"`)], "<li>"), "six actions")
	for _, c := range res.Caps {
		assert.Contains(t, page, c.Reason)
		assert.Contains(t, page, strings.Join(c.Sources, "; "))
	}
	for _, f := range res.Findings {
		if d, ok := res.NextDeadline(f); ok {
			assert.Contains(t, page, `<span class="finding-deadline">`+d.Display+" ("+d.Authority+", "+d.Relative()+")</span>", f.Item)
		}
	}
	nist := body(t, ts.do(req{path: "/scans/" + seedTLSWithChains(t, ts, rules.NIST), headers: bearer(testOpsToken)}))
	assert.Regexp(t, `<span class="finding-deadline">[^<]+ \([^<]+, in \d+ (days?|years?)\)</span>`, nist, "the P-384 chain's findings carry deadlines with the time remaining")
	assert.Contains(t, page, "Revocation: not checked.")
	assert.Contains(t, page, `Certificate chain <span class="meta">(graded: what an ML-DSA-only client gets)</span>`)
	assert.Contains(t, page, "Also served: what Chrome gets")
	assert.Contains(t, page, "Also served: what a client without ML-DSA gets")
	assert.Contains(t, page, "The same chain as what Chrome gets.")
	assert.Contains(t, page, "Target: <bdi>www.example.com:443</bdi> (<bdi>8.8.8.8:443</bdi>)", "the target and address are quoted values")
	assert.NotContains(t, page, `id="scan-record"`, "internal mode keeps no browser record")
	checkResultScript(t, page)
}

func checkResultScript(t *testing.T, page string) {
	t.Helper()
	assert.NotContains(t, page, "<style")
	assert.NotContains(t, page, " style=")
	assert.NotRegexp(t, ` on[a-z]+="`, page)
}

// R15: a P-256 CA key chaining to a private anchor gives the Chrome warning as a visible alert
// and the browser_trust finding (rating guide R15, D-083).
func TestResultPage_R15Warning(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	resp := ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "p256-intermediate.pem")})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var out map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	page := body(t, ts.do(req{path: "/scans/" + out["id"].(string), headers: bearer(testOpsToken)}))
	checkPage(t, "R15", page)
	// A private anchor: no cap, so a petrol-tint note, not the red Chrome warning (owner's
	// first-look review, 6 December 2026).
	assert.Regexp(t, `<div class="notice notice-info" role="note"><strong class="notice-label">Note</strong><div><p>An ECDSA P-256 CA key is in this chain\. The chain ends at a trust anchor that is not in the Chrome Root Store, so `, page)
	assert.NotContains(t, page, "r15-warning")
	assert.NotContains(t, page, `id="h-notes"`, "the note is not repeated in the Notes card")
	assert.Contains(t, page, `<p class="meta">Browser trust, advisory action`, "categories as words")
	assert.Contains(t, page, "This is a certificate-only grade.")
	assert.Contains(t, page, "Revocation: not checked.", "uploads never get revocation checks")
	assert.NotContains(t, page, "/rescan", "no rescan for uploads")
}

// Status: queued and running scans show a polling fragment with a no-JS refresh link; the
// fragment replaces itself and asks for a refresh when finished; failures show their fixed
// sentence only.
func TestResultPage_StatusAndErrors(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	mk := func() *store.Scan {
		sc := &store.Scan{Kind: "tls", Target: "www.example.com", Port: 443, Profile: "cnsa2", Source: "portal",
			SubmittedBy: "anonymous", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(), Listed: true}
		require.NoError(t, ts.db.CreateScan(context.Background(), sc))
		return sc
	}
	q := mk()
	page := body(t, ts.do(req{path: "/scans/" + q.ID}))
	checkPage(t, "queued", page)
	assert.Contains(t, page, `hx-get="/scans/`+q.ID+`/status" hx-trigger="every 2s" hx-swap="outerHTML"`)
	assert.Contains(t, page, `role="status" aria-live="polite"`)
	assert.Contains(t, page, "<p>Queued, waiting for a free scanner.</p>")
	assert.Contains(t, page, `<a href="/scans/`+q.ID+`">Refresh</a>`, "works without JavaScript")
	frag := ts.do(req{path: "/scans/" + q.ID + "/status"})
	fb := body(t, frag)
	assert.Empty(t, frag.Header.Get("HX-Refresh"))
	assert.True(t, strings.HasPrefix(fb, `<div id="status"`), "the fragment replaces itself")
	assert.NotContains(t, fb, "<html")

	require.NoError(t, ts.db.StartScan(context.Background(), q.ID, ts.clock.Now()))
	assert.Contains(t, body(t, ts.do(req{path: "/scans/" + q.ID + "/status"})), "<p>Scanning since ")
	require.NoError(t, ts.db.FailScan(context.Background(), q.ID, msgConnLimit, ts.clock.Now()))
	assert.Equal(t, "true", ts.do(req{path: "/scans/" + q.ID + "/status"}).Header.Get("HX-Refresh"))
	page = body(t, ts.do(req{path: "/scans/" + q.ID}))
	assert.Contains(t, page, `<div class="notice notice-error" role="alert"><div><p>`+template.HTMLEscapeString(msgConnLimit)+`</p>`)
	assert.NotContains(t, page, "hx-get")
}

// Public mode: the result page carries the data-* record for recent.js; unsaved uploads never.
func TestResultPage_PublicRecord(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	id := seedTLSWithChains(t, ts, rules.NIST)
	page := body(t, ts.do(req{path: "/scans/" + id}))
	assert.Regexp(t, `<div id="scan-record" hidden data-id="`+id+`" data-host="www.example.com" data-port="443" data-profile="nist" data-grade="[A-F+T M]+" data-time="2026-12-05T12:00:00Z"></div>`, page)
	assert.Contains(t, page, `<script src="/static/recent.js" defer></script>`)
	unsaved := body(t, ts.formUpload(mpPart{name: "file", filename: "c.der", data: fixtureBytes(t, "mldsa87.pem")}))
	assert.NotContains(t, unsaved, "scan-record")
	checkPage(t, "unsaved upload", unsaved)
}

func TestHomePage(t *testing.T) {
	t.Parallel()
	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	id := seedTLSWithChains(t, in, rules.CNSA2)
	page := body(t, in.do(req{path: "/", headers: bearer(testOpsToken)}))
	checkPage(t, "home internal", page)
	assert.Contains(t, page, `<a class="mono recent-target" href="/scans/`+id+`"><bdi>www.example.com</bdi>:443</a>`, "the shared recent list")
	assert.Contains(t, page, `<strong>15 March 2027</strong><span class="meta">in 100 days</span>`, "days remaining on the injected clock")
	assert.Contains(t, page, `<span class="meta mono">Chrome, Microsoft Edge and Apple</span>`)
	first, _, _ := strings.Cut(page[strings.Index(page, `id="h-dl"`):], "<details")
	for _, d := range []string{"15 January 2027", "23 February 2027", "15 March 2027"} {
		assert.Contains(t, first, "<strong>"+d+"</strong>", "shown without opening the full list (D-152)")
	}
	assert.Contains(t, page, "a CA key that browsers will stop trusting")
	assert.Contains(t, page, "Save to history")
	assert.NotContains(t, page, `id="recent"`)
	assert.NotContains(t, page, "recent.js")
	assert.NotContains(t, page, "limited to selected domains")

	off := newUploadServer(t)
	assert.Contains(t, body(t, off.do(req{path: "/", headers: bearer(testOpsToken)})), "Portal scans are disabled until an administrator sets QUANTUMSSL_ALLOWED_TARGETS.")

	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	seedTLSWithChains(t, pub, rules.CNSA2)
	page = body(t, pub.do(req{path: "/"}))
	checkPage(t, "home public", page)
	assert.Contains(t, page, `<div id="recent"`)
	assert.NotContains(t, page, "/scans/", "no shared list in public mode")
	assert.Contains(t, page, "Create a shareable link")
	assert.NotContains(t, page, "limited to selected domains")
	r := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ALLOWED_TARGETS", "ours.example.net")
	assert.Contains(t, body(t, r.do(req{path: "/"})), `role="status"><div><p>Scans are currently limited to selected domains.</p>`, "G17 notice")
}

// Admin: read-only settings, tokens (shown once), revocation, audit paging (plan §13).
func TestAdminPages(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com,10.20.0.0/16", "QUANTUMSSL_ALLOWED_PORTS", "25",
		"QUANTUMSSL_DENY_CIDRS", "34.118.224.0/20")
	sc := ts.login(testAdminToken)
	page := body(t, ts.do(req{path: "/admin", cookies: []*http.Cookie{sc}}))
	checkPage(t, "admin", page)
	for _, want := range []string{"example.com,10.20.0.0/16", "25, 443, 465", "34.118.224.0/20", "not allowed", "<dt>Revocation checks</dt><dd>off</dd>"} {
		assert.Contains(t, page, want)
	}
	field := csrfFieldRE.FindStringSubmatch(page)[1]
	post := func(path string, form url.Values) *http.Response {
		return ts.do(req{method: http.MethodPost, path: path, form: form, cookies: []*http.Cookie{sc}})
	}
	assert.Equal(t, http.StatusForbidden, post("/admin/tokens", url.Values{"name": {"ci"}, "scope": {"read"}}).StatusCode, "CSRF")
	assert.Equal(t, http.StatusBadRequest, post("/admin/tokens", url.Values{"csrf": {field}, "name": {"ci"}}).StatusCode, "no scope")
	assert.Equal(t, http.StatusBadRequest, post("/admin/tokens", url.Values{"csrf": {field}, "name": {strings.Repeat("n", 65)}, "scope": {"read"}}).StatusCode)
	assert.Equal(t, http.StatusBadRequest, post("/admin/tokens", url.Values{"csrf": {field}, "name": {"ci"}, "scope": {"root"}}).StatusCode)
	resp := post("/admin/tokens", url.Values{"csrf": {field}, "name": {"ci"}, "scope": {"read", "scan"}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	page = body(t, resp)
	tok := regexp.MustCompile(`<code class="token token-box">(qssl_[A-Za-z0-9_-]{43})</code>`).FindStringSubmatch(page)
	require.NotNil(t, tok, "the new token is shown")
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", headers: bearer(tok[1])}).StatusCode, "and works")
	again := body(t, ts.do(req{path: "/admin", cookies: []*http.Cookie{sc}}))
	assert.NotContains(t, again, tok[1], "shown only once")
	assert.Contains(t, again, "<td>ci</td><td>read scan</td>")
	assert.NotContains(t, ts.logs.String(), tok[1])

	toks, err := ts.db.Tokens(context.Background())
	require.NoError(t, err)
	var ci store.Token
	for _, tk := range toks {
		if tk.Name == "ci" {
			ci = tk
		}
	}
	require.NotEmpty(t, ci.ID)
	toks = []store.Token{ci}
	assert.Equal(t, http.StatusForbidden, post("/admin/tokens/"+toks[0].ID+"/revoke", url.Values{"csrf": {"x"}}).StatusCode)
	resp = post("/admin/tokens/"+toks[0].ID+"/revoke", url.Values{"csrf": {field}})
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/", headers: bearer(tok[1])}).StatusCode, "revoked")
	assert.Equal(t, http.StatusConflict, post("/admin/tokens/"+toks[0].ID+"/revoke", url.Values{"csrf": {field}}).StatusCode)
	assert.Equal(t, http.StatusNotFound, post("/admin/tokens/"+store.NewID()+"/revoke", url.Values{"csrf": {field}}).StatusCode)
	assert.Contains(t, body(t, ts.do(req{path: "/admin", cookies: []*http.Cookie{sc}})), "revoked 5 December 2026")

	// Audit log: newest first, 100 per page, ?before=<id>.
	for i := range 150 {
		require.NoError(t, ts.db.Audit(context.Background(), store.AuditEntry{At: ts.clock.Now().Add(time.Duration(i) * time.Second), Actor: "server", Action: fmt.Sprintf("test.%03d", i)}))
	}
	first := body(t, ts.do(req{path: "/admin/audit", cookies: []*http.Cookie{sc}}))
	checkPage(t, "audit", first)
	assert.Equal(t, 100, strings.Count(first, `<tr><td class="mono">`))
	assert.Contains(t, first, "test.149")
	older := regexp.MustCompile(`href="/admin/audit\?before=(\d+)">Older entries`).FindStringSubmatch(first)
	require.NotNil(t, older)
	second := body(t, ts.do(req{path: "/admin/audit?before=" + older[1], cookies: []*http.Cookie{sc}}))
	assert.NotContains(t, second, "test.149")
	assert.NotContains(t, second, "Older entries")
	assert.Equal(t, http.StatusBadRequest, ts.do(req{path: "/admin/audit?before=x", cookies: []*http.Cookie{sc}}).StatusCode)

	readTok, _ := ts.addToken("reader", scopeRead)
	assert.Equal(t, http.StatusForbidden, ts.do(req{path: "/admin/audit", headers: bearer(readTok)}).StatusCode)
}

// Every page that exists in step 7 passes the shared checks (labels, landmarks, htmx config,
// external scripts only), in both modes and at every status.
func TestPages_Accessibility(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	sc := ts.login(testAdminToken)
	for _, p := range []string{"/", "/admin", "/admin/audit", "/nope"} {
		checkPage(t, p, body(t, ts.do(req{path: p, cookies: []*http.Cookie{sc}})))
	}
	checkPage(t, "login", body(t, newUploadServer(t).do(req{path: "/login"})))
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	checkPage(t, "public home", body(t, pub.do(req{path: "/"})))
}

// internalRefsIn lists up to n internal references in s; the guides cited by name are not
// internal references (owner's first-look review, 6 December 2026).
func internalRefsIn(s string, n int) []string {
	s = strings.Join(strings.Fields(s), " ")                                                                                                                   // a PDF line break may split a guide's name
	return internalRefRE.FindAllString(strings.NewReplacer("QuantumSSL rating guide", "", "SSL Labs rating guide", "", "Labs rating guide", "").Replace(s), n) // extracted PDF text can split "SSL Labs" across table cells
}

var internalRefRE = regexp.MustCompile(`spec/|docs/|DECISIONS|\bD-\d{3}\b|\bQ-\d+\b|rating guide|go\.sum|golang\.org/|github\.com/|_over_|min_of_|day\(s\)`)

// D-099: public mode shows no internal references anywhere a visitor looks (pages, result.json,
// the API, unsaved uploads), never a "Log in" link, NIST as the default profile, and "Also sent
// by the server" for extra certificates in a TLS result. Since the first-look review (6 December
// 2026) internal mode has no internal references either: the guides are cited by name.
func TestPublicMode_NoInternalReferences(t *testing.T) {
	t.Parallel()
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_API", "true")
	ids := []string{seedTLSWithChains(t, pub, rules.CNSA2), seedTLSWithChains(t, pub, rules.NIST), seedTLSWithExtra(t, pub)}
	for _, f := range []string{"p256-intermediate.pem", "mldsa87-leaf-only.pem", "rsa3072.pem", "md5.pem"} {
		resp := pub.formUpload(mpPart{name: "file", filename: f, data: fixtureBytes(t, f)}, mpPart{name: "save", data: []byte("on")})
		require.Equal(t, http.StatusSeeOther, resp.StatusCode, f)
		ids = append(ids, strings.TrimPrefix(resp.Header.Get("Location"), "/scans/"))
		unsaved := body(t, pub.formUpload(mpPart{name: "file", filename: f, data: fixtureBytes(t, f)}))
		assert.Empty(t, internalRefsIn(unsaved, 3), "unsaved upload %s", f)
	}
	outputs := map[string]string{"home": body(t, pub.do(req{path: "/"}))}
	for _, id := range ids {
		outputs["page "+id] = body(t, pub.do(req{path: "/scans/" + id}))
		outputs["json "+id] = body(t, pub.do(req{path: "/scans/" + id + "/result.json"}))
		outputs["api "+id] = body(t, pub.do(req{path: "/api/v1/scans/" + id}))
	}
	for name, out := range outputs {
		assert.Empty(t, internalRefsIn(out, 3), name)
		assert.NotContains(t, out, `href="/login"`, name)
	}
	assert.Contains(t, outputs["home"], `<input type="radio" id="profile-nist" name="profile" value="nist" checked>NIST guidance`, "public default profile NIST")
	assert.Contains(t, outputs["page "+ids[2]], "Also sent by the server, not in the chain")
	assert.Contains(t, outputs["page "+ids[0]], `<span class="meta">&#215; `, "the weights")
	rows, err := pub.db.Findings(context.Background(), ids[0])
	require.NoError(t, err)
	for _, r := range rows {
		assert.Empty(t, internalRefsIn(r.Detail+" "+r.SourceRef, 1), "stored finding rows")
	}

	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	page := body(t, in.do(req{path: "/scans/" + seedTLSWithChains(t, in, rules.CNSA2), headers: bearer(testOpsToken)}))
	assert.Empty(t, internalRefsIn(page, 3), "internal mode has no internal references either (owner, 6 December 2026)")
	assert.Contains(t, page, "QuantumSSL rating guide §", "the guide is cited by name")
	assert.Contains(t, page, "(best &#43; worst) / 2", "scoring methods are words in both modes (html/template escapes +)")
	assert.NotContains(t, page, "best_plus_worst_over_2")
	assert.Contains(t, body(t, in.do(req{path: "/"})), `href="/login"`, "internal token mode keeps the login link")
	assert.Contains(t, body(t, in.do(req{path: "/", headers: bearer(testOpsToken)})), `<input type="radio" id="profile-cnsa2" name="profile" value="cnsa2" checked>CNSA 2.0 (stricter)`, "internal default profile CNSA 2.0")
}

// seedTLSWithExtra stores a TLS result whose server also sent a certificate that is not in the
// chain.
func seedTLSWithExtra(t *testing.T, ts *testServer) string {
	t.Helper()
	chain := append(append([][]byte{}, mustBundle(t, "mldsa87.pem").DER...), mustBundle(t, "p384.pem").DER[0])
	scan := &tlsprobe.Result{Target: "extra.example.com:443", Address: "8.8.4.4:443",
		Protocols: []tlsprobe.Protocol{{ID: "tls1.3", Supported: true}},
		Groups:    []tlsprobe.Group{{Code: 0x0202, Name: "MLKEM1024", Via: "hrr", Recognised: true}},
		Suites: []tlsprobe.ProtocolSuites{{Protocol: "tls1.3", Suites: []tlsprobe.SuiteInfo{
			{Code: 0x1302, Name: "TLS_AES_256_GCM_SHA384", Kex: "tls13", Cipher: "AES-256-GCM"}}}},
		Chain: chain, Chains: []tlsprobe.CollectedChain{{Kind: tlsprobe.ChainAny, Source: "any", Chain: chain}}}
	j := &job{target: "extra.example.com", port: 443, profile: "nist", submittedBy: "anonymous"}
	o, err := ts.s.grade(context.Background(), j, scan)
	require.NoError(t, err)
	sc := &store.Scan{Kind: "tls", Target: "extra.example.com", Port: 443, Profile: "nist", Source: "portal",
		SubmittedBy: "anonymous", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(), Listed: true}
	require.NoError(t, ts.db.SaveDone(context.Background(), sc, o))
	return sc.ID
}
