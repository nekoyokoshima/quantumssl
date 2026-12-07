//go:build screens

package server

// The screenshot run for the owner's review (plan 3c §13) and the browser checks of §11. Local
// only, never in CI: `make screens` (needs Chrome; QUANTUMSSL_CHROME names another binary).
// chromedp is a test-only dependency behind this build tag (D-117).

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// screenSite is a seeded portal on a loopback listener. Pages that only exist as the answer to
// a POST (an unsaved upload, a failed login) are captured once and served at /__screens/<name>
// with the portal's own headers, so the browser sees exactly what a visitor would.
type screenSite struct {
	base     string // the URL the browser uses; sites differ in host name, so their cookies do not mix
	ts       *testServer
	srv      *httptest.Server
	captured map[string]*http.Response
	bodies   map[string][]byte
	cookie   *http.Cookie // the admin session, set in the browser for this site
}

func newScreenSite(t *testing.T, ts *testServer, host string) *screenSite {
	t.Helper()
	site := &screenSite{ts: ts, captured: map[string]*http.Response{}, bodies: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /__screens/{name}", func(w http.ResponseWriter, r *http.Request) {
		resp, ok := site.captured[r.PathValue("name")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		for k, v := range resp.Header {
			// A replayed login answer must not change the browser's session, and a report is shown,
			// not downloaded.
			if k != "Set-Cookie" && k != "Content-Disposition" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(site.bodies[r.PathValue("name")])
	})
	mux.Handle("/", ts.h)
	site.srv = httptest.NewServer(mux)
	t.Cleanup(site.srv.Close)
	site.base = strings.Replace(site.srv.URL, "127.0.0.1", host, 1)
	return site
}

func (s *screenSite) capture(t *testing.T, name string, resp *http.Response) {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	s.captured[name], s.bodies[name] = resp, b
}

// seedScreenTLS stores a done TLS scan graded from a probe result built from a certificate
// fixture, as a portal scan would be.
func seedScreenTLS(t *testing.T, ts *testServer, target string, profile rules.Profile, chain string, groups ...tlsprobe.Group) string {
	t.Helper()
	der := mustBundle(t, chain).DER
	scan := &tlsprobe.Result{
		Target: target + ":443", Address: "203.0.113.10:443",
		Protocols: []tlsprobe.Protocol{{ID: "tls1.3", Supported: true}},
		Groups:    groups,
		Suites: []tlsprobe.ProtocolSuites{{Protocol: "tls1.3", Suites: []tlsprobe.SuiteInfo{
			{Code: 0x1302, Name: "TLS_AES_256_GCM_SHA384", Kex: "tls13", Cipher: "AES-256-GCM"}}}},
		Chain:  der,
		Chains: []tlsprobe.CollectedChain{{Kind: tlsprobe.ChainBrowser, Source: "chrome probe", Chain: der}},
	}
	j := &job{target: target, port: 443, profile: string(profile), submittedBy: "admin"}
	o, err := ts.s.grade(context.Background(), j, scan)
	require.NoError(t, err)
	sc := &store.Scan{Kind: "tls", Target: target, Port: 443, Profile: string(profile), Source: "portal",
		SubmittedBy: "admin", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(), Listed: true}
	require.NoError(t, ts.db.SaveDone(context.Background(), sc, o))
	return sc.ID
}

var (
	groupHybrid = tlsprobe.Group{Code: 0x11EC, Name: "X25519MLKEM768", Recognised: true}
	groupX25519 = tlsprobe.Group{Code: 0x001D, Name: "x25519", Recognised: true}
	groupP384   = tlsprobe.Group{Code: 0x0018, Name: "secp384r1", Recognised: true}
	groupMLKEM  = tlsprobe.Group{Code: 0x0202, Name: "MLKEM1024", Recognised: true}
)

// shot is one page to capture.
type shot struct {
	name  string
	site  *screenSite
	path  string
	nojs  bool   // also capture at 375 px with scripting off
	print bool   // also capture the print rendering (reports)
	pdf   string // the report path whose PDF is saved next to the screenshots
}

// browserChecks run on every capture with scripting on (plan 3c §11).
const describeJS = `function d(el){var s=el.tagName.toLowerCase();if(el.id)s+='#'+el.id;if(el.className&&typeof el.className==='string')s+='.'+el.className.trim().split(/\s+/).join('.');var tx=(el.textContent||el.value||'').trim().replace(/\s+/g,' ').slice(0,40);return s+(tx?' "'+tx+'"':'');}`

const touchJS = `(function(){` + describeJS + `var bad=[];
document.querySelectorAll('button, select, summary, .btn, input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]), nav:not(.breadcrumb) a, label.check').forEach(function(el){
var r=el.getBoundingClientRect(); if(r.width===0&&r.height===0)return; if(el.closest('.visually-hidden'))return;
var cs=getComputedStyle(el); if(cs.display==='none'||cs.visibility==='hidden')return;
if(r.height<43.5||(el.matches('button, .btn, summary')&&r.width<43.5))bad.push(d(el)+' is '+Math.round(r.width)+'x'+Math.round(r.height));});
return bad;})()`

const overflowJS = `(function(){` + describeJS + `var w=document.scrollingElement.scrollWidth, v=window.innerWidth; if(w<=v)return [];
var out=[]; document.querySelectorAll('body *').forEach(function(el){ if(out.length>=3)return; var r=el.getBoundingClientRect();
if(r.right>v+1&&!(el.parentElement&&el.parentElement.getBoundingClientRect().right>v+1))out.push(d(el)+' reaches '+Math.round(r.right)+' px');});
return ['page is '+w+' px wide in a '+v+' px window'+(out.length?': '+out.join('; '):'')];})()`

// cardOverflowJS lists boxes (cards, notices, the lattice panel, the deadline list) with content
// sticking out of them at any width (owner's first-look review, j). Content inside a scrolling
// table wrapper or a code block is exempt: they scroll by design.
const cardOverflowJS = `(function(){` + describeJS + `var bad=[];
document.querySelectorAll('.card, .notice, .lattice, .deadline-list, .chain-cert').forEach(function(box){
var b=box.getBoundingClientRect(); if(b.width===0)return; var hit=null;
box.querySelectorAll('*').forEach(function(el){ if(hit)return; var w=el.closest('.table-wrap, pre'); if(w&&w!==el&&box.contains(w))return;
var r=el.getBoundingClientRect(); if(r.width===0||r.height===0)return;
if(r.right>b.right+1||r.left<b.left-1)hit=d(el)+' sticks out of '+d(box)+' by '+Math.round(Math.max(r.right-b.right,b.left-r.left))+' px';});
if(hit)bad.push(hit);});return bad;})()`

// tableScrollJS lists tables that need sideways scrolling: at desktop width every table must fit
// its box, scroll box or not (owner's final review). The operator's own pages (.prose) must fit at every
// width: people read the privacy policy on a phone (owner's review of the pages, 7 December 2026).
const tableScrollJS = `(function(){var bad=[];document.querySelectorAll(window.innerWidth>=1000?'table':'.prose table').forEach(function(t){
var box=t.closest('.table-wrap')||t.parentElement; var r=t.getBoundingClientRect(); if(r.width===0)return;
if(t.scrollWidth>box.clientWidth+1||r.right>box.getBoundingClientRect().right+1)bad.push('table "'+((t.querySelector('caption')||{}).textContent||(box.getAttribute('aria-label')||'')).trim().slice(0,50)+'" needs sideways scrolling ('+t.scrollWidth+' px in '+box.clientWidth+' px)');});return bad;})()`

const motionJS = `(function(){` + describeJS + `var bad=[];document.querySelectorAll('*').forEach(function(el){var cs=getComputedStyle(el);
if(cs.transitionDuration.split(',').some(function(x){return parseFloat(x)>0})||cs.animationDuration.split(',').some(function(x){return parseFloat(x)>0}))bad.push(d(el)+' moves');});return bad;})()`

const focusJS = `(function(){` + describeJS + `var el=document.activeElement; if(!el||el===document.body)return ''; var cs=getComputedStyle(el);
if(cs.outlineStyle==='solid'&&cs.outlineWidth==='2px'&&cs.outlineOffset==='2px'&&cs.outlineColor==='rgb(0, 97, 107)')return 'ok '+d(el);
return 'bad '+d(el)+' outline '+cs.outlineStyle+' '+cs.outlineWidth+' '+cs.outlineColor+' offset '+cs.outlineOffset;})()`

const cspInitJS = `window.__qssl=[];document.addEventListener('securitypolicyviolation',function(e){window.__qssl.push('CSP '+e.violatedDirective+' blocked '+e.blockedURI);});`

const foreignJS = `(function(){var bad=(window.__qssl||[]).slice();performance.getEntriesByType('resource').forEach(function(e){if(e.name.indexOf(location.origin+'/')!==0)bad.push('request outside the site: '+e.name);});return bad;})()`

func TestScreens(t *testing.T) {
	out := os.Getenv("QUANTUMSSL_SCREENS_DIR")
	if out == "" {
		t.Skip("set QUANTUMSSL_SCREENS_DIR (make screens)")
	}
	chrome := os.Getenv("QUANTUMSSL_CHROME")
	if chrome == "" {
		chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	}
	if _, err := os.Stat(chrome); err != nil {
		t.Skipf("no Chrome at %s (set QUANTUMSSL_CHROME)", chrome)
	}
	require.NoError(t, os.MkdirAll(out, 0o750))

	shots := screenShots(t)
	if only := os.Getenv("QUANTUMSSL_SCREENS_ONLY"); only != "" {
		var keep []shot
		for _, s := range shots {
			for _, p := range strings.Split(only, ",") {
				if strings.HasPrefix(s.name, strings.TrimSpace(p)) {
					keep = append(keep, s)
					break
				}
			}
		}
		shots = keep
	}

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chrome),
		// Only the loopback test servers resolve: any other request fails (no CDN, no fonts or
		// scripts from elsewhere), and foreignJS reports it.
		chromedp.Flag("host-resolver-rules", "MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost"),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("font-render-hinting", "none"))
	actx, cancelA := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancelA()
	ctx, cancelB := chromedp.NewContext(actx)
	defer cancelB()
	require.NoError(t, chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, tg *chromedp.Target) error {
		_, err := cdp.Call(ctx, tg, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: cspInitJS})
		return err
	})))
	setCookies := map[*screenSite]bool{}

	// Problems are grouped by message, with the captures that show them.
	problems := map[string][]string{}
	site := regexp.MustCompile(`http://(127\.0\.0\.1|localhost):\d+`)
	report := func(name string, list []string) {
		for _, p := range list {
			p = site.ReplaceAllString(p, "")
			problems[p] = append(problems[p], name)
		}
	}
	for _, s := range shots {
		if s.site.cookie != nil && !setCookies[s.site] {
			c := s.site.cookie
			require.NoError(t, chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, tg *chromedp.Target) error {
				_, err := cdp.Call(ctx, tg, network.SetCookie, network.SetCookieParams{Name: c.Name, Value: c.Value, URL: s.site.base + "/"})
				return err
			})))
			setCookies[s.site] = true
		}
		target := s.site.base + s.path
		for _, w := range []int64{1280, 375} {
			name := fmt.Sprintf("%s-%d", s.name, w)
			img, list := captureScreen(t, ctx, target, w, false, false)
			require.NoError(t, os.WriteFile(filepath.Join(out, name+".jpg"), img, 0o600))
			report(name, list)
			if w == 1280 {
				report(name, focusWalk(t, ctx))
				report(name+" (reduced motion)", reducedMotion(t, ctx, target))
			}
		}
		if s.nojs {
			name := s.name + "-375-nojs"
			img, list := captureScreen(t, ctx, target, 375, true, false)
			require.NoError(t, os.WriteFile(filepath.Join(out, name+".jpg"), img, 0o600))
			report(name, list)
		}
		if s.print {
			img, _ := captureScreen(t, ctx, target, 1280, false, true)
			require.NoError(t, os.WriteFile(filepath.Join(out, s.name+"-print.jpg"), img, 0o600))
		}
	}
	writeScreenPDFs(t, out, shots)
	msgs := make([]string, 0, len(problems))
	for p := range problems {
		msgs = append(msgs, p)
	}
	sort.Strings(msgs)
	for _, p := range msgs {
		t.Errorf("%s\n        on %s", p, strings.Join(slices.Compact(problems[p]), ", "))
	}
	t.Logf("%d pages captured in %s, %d problems", len(shots), out, len(problems))
}

// captureScreen loads the page at the width (scale 2 for phones), waits for fonts, and returns a
// full-page JPEG (quality 90) and the problems the checks found.
func captureScreen(t *testing.T, ctx context.Context, target string, width int64, nojs, print bool) ([]byte, []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	scale := 1.0
	if width < 600 {
		scale = 2
	}
	media := ""
	if print {
		media = "print"
	}
	require.NoError(t, chromedp.Do(ctx,
		chromedp.EmulateViewport(width, 900, chromedp.EmulateScale(scale)),
		cdpDo(emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: nojs}),
		cdpDo(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Media: media}),
		chromedp.Navigate(target),
	), target)
	var problems []string
	if !nojs {
		_, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.fonts.ready.then(function(){return true})`, chromedp.EvalAwaitPromise))
		require.NoError(t, err)
		for _, js := range []string{touchJS, foreignJS, cardOverflowJS, tableScrollJS} {
			list, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](js))
			require.NoError(t, err)
			problems = append(problems, list...)
		}
		if width < 600 {
			list, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](overflowJS))
			require.NoError(t, err)
			problems = append(problems, list...)
		}
	}
	// JPEG stops at 65,535 pixels: a very tall page is captured at scale 1.
	if h, err := chromedp.Run(ctx, chromedp.Evaluate[float64](`document.documentElement.scrollHeight`)); err == nil && h*scale > 60000 {
		require.NoError(t, chromedp.Do(ctx, chromedp.EmulateViewport(width, 900, chromedp.EmulateScale(1))))
	}
	img, err := chromedp.Run(ctx, chromedp.FullScreenshot(90))
	require.NoError(t, err)
	if nojs {
		require.NoError(t, chromedp.Do(ctx, cdpDo(emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: false})))
	}
	if print {
		require.NoError(t, chromedp.Do(ctx, cdpDo(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{})))
	}
	return img, problems
}

// focusWalk tabs through the page (at most 60 stops) and checks the ring on each stop.
func focusWalk(t *testing.T, ctx context.Context) []string {
	t.Helper()
	var bad []string
	seen := map[string]bool{}
	for i := 0; i < 60; i++ {
		require.NoError(t, chromedp.Do(ctx, chromedp.KeyEvent(kb.Tab)))
		v, err := chromedp.Run(ctx, chromedp.Evaluate[string](focusJS))
		require.NoError(t, err)
		if v == "" || seen[v] {
			break
		}
		seen[v] = true
		if strings.HasPrefix(v, "bad ") {
			bad = append(bad, "focus ring: "+strings.TrimPrefix(v, "bad "))
		}
	}
	return bad
}

// reducedMotion reloads the page with prefers-reduced-motion: reduce and lists anything that
// still moves.
func reducedMotion(t *testing.T, ctx context.Context, target string) []string {
	t.Helper()
	require.NoError(t, chromedp.Do(ctx,
		cdpDo(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-reduced-motion", Value: "reduce"}}}),
		chromedp.Navigate(target)))
	list, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](motionJS))
	require.NoError(t, err)
	require.NoError(t, chromedp.Do(ctx, cdpDo(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{})))
	return list
}

// cdpDo is a protocol command as an action.
func cdpDo[P any](c cdp.Command[P, cdp.Empty], p P) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, tg *chromedp.Target) error {
		_, err := cdp.Call(ctx, tg, c, p)
		return err
	})
}

// writeScreenPDFs saves the PDF reports next to the screenshots (A4).
func writeScreenPDFs(t *testing.T, out string, shots []shot) {
	t.Helper()
	for _, s := range shots {
		if s.pdf == "" {
			continue
		}
		u, err := url.Parse(s.pdf)
		require.NoError(t, err)
		q := u.Query()
		q.Set("format", "pdf")
		q.Set("paper", "a4")
		u.RawQuery = q.Encode()
		var cookies []*http.Cookie
		if s.site.cookie != nil {
			cookies = []*http.Cookie{s.site.cookie}
		}
		resp := s.site.ts.do(req{path: u.String(), cookies: cookies})
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s -> %s", u.String(), resp.Header.Get("Location"))
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(out, s.name+".pdf"), b, 0o600))
	}
}

// screenShots seeds an internal and a public portal and lists the pages of plan 3c §13.
func screenShots(t *testing.T) []shot {
	t.Helper()
	// Internal mode, as the admin.
	inTS := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com", "QUANTUMSSL_DOWNLOADS_DIR", downloadsFixture(t))
	in := newScreenSite(t, inTS, "127.0.0.1")

	older := seedScreenTLS(t, inTS, "www.example.com", rules.CNSA2, "p384.pem", groupX25519, groupP384)
	inTS.clock.advance(26 * time.Hour)
	tlsR15 := seedScreenTLS(t, inTS, "www.example.com", rules.CNSA2, "p256-intermediate.pem", groupHybrid, groupX25519, groupP384)
	inTS.clock.advance(2 * time.Hour)
	seedScreenTLS(t, inTS, "www.example.com", rules.NIST, "p256-intermediate.pem", groupHybrid, groupX25519, groupP384)
	inTS.clock.advance(time.Hour)
	seedScreenTLS(t, inTS, "pq.example.com", rules.CNSA2, "mldsa87.pem", groupMLKEM)
	queued := inTS.putScan(inTS.clock.Now(), store.StatusQueued, func(s *store.Scan) { s.Target = "queued.example.com" })
	running := inTS.putScan(inTS.clock.Now(), store.StatusRunning, func(s *store.Scan) { s.Target = "running.example.com" })
	failed := inTS.putScan(inTS.clock.Now(), store.StatusQueued, func(s *store.Scan) { s.Target = "mail.example.com"; s.Port = 993 })
	require.NoError(t, inTS.db.StartScan(context.Background(), failed.ID, inTS.clock.Now()))
	require.NoError(t, inTS.db.FailScan(context.Background(), failed.ID, "Could not connect to mail.example.com:993. The host did not answer within 10 seconds.", inTS.clock.Now()))
	inTS.addToken("ci-pipeline", scopeRead)
	in.cookie = inTS.login(testAdminToken) // after the clock moves: sessions last 12 hours

	field, cookies := inTS.formCSRF("/login", req{})
	in.capture(t, "login", inTS.do(req{path: "/login"}))
	in.capture(t, "login-error", inTS.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {"qssl_wrong"}}, cookies: cookies}))
	rec := httptest.NewRecorder()
	inTS.s.fail(rec, httptest.NewRequest(http.MethodGet, "http://portal.example/", nil), http.StatusTooManyRequests, "Too many requests; try again later.")
	in.capture(t, "error-429", rec.Result())
	reportTLS := "/scans/" + tlsR15 + "/report?format=html&paper=a4"
	reportCmp := "/compare/report?a=" + older + "&b=" + tlsR15 + "&format=html&paper=a4"
	in.capture(t, "report-tls", inTS.do(req{path: reportTLS, cookies: []*http.Cookie{in.cookie}}))
	in.capture(t, "report-compare", inTS.do(req{path: reportCmp, cookies: []*http.Cookie{in.cookie}}))

	// Public mode, anonymous.
	pubTS := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_HOSTNAME", "portal.example,localhost")
	pub := newScreenSite(t, pubTS, "localhost")
	pubTLS := seedScreenTLS(t, pubTS, "www.example.com", rules.NIST, "p256-intermediate.pem", groupHybrid, groupX25519)
	resp := pubTS.formUpload(mpPart{name: "file", filename: "api-chain.pem", data: fixtureBytes(t, "mldsa87.pem")}, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	saved := resp.Header.Get("Location")
	field, cookies = pubTS.formCSRF("/", req{})
	pub.capture(t, "home-error", pubTS.do(req{method: http.MethodPost, path: "/scans", cookies: cookies,
		form: url.Values{"csrf": {field}, "host": {"bad host"}, "sni": {"mail.example.com"}}}))
	pub.capture(t, "cert-unsaved", pubTS.formUpload(mpPart{name: "file", filename: "api-chain.pem", data: fixtureBytes(t, "mldsa87.pem")}))

	return []shot{
		{name: "home-internal", site: in, path: "/"},
		{name: "home-public", site: pub, path: "/", nojs: true},
		{name: "home-error", site: pub, path: "/__screens/home-error"},
		{name: "scan-queued", site: in, path: "/scans/" + queued.ID, nojs: true},
		{name: "scan-running", site: in, path: "/scans/" + running.ID},
		{name: "tls-result", site: in, path: "/scans/" + tlsR15, nojs: true},
		{name: "tls-result-public", site: pub, path: "/scans/" + pubTLS},
		{name: "tls-failed", site: in, path: "/scans/" + failed.ID},
		{name: "cert-saved", site: pub, path: saved},
		{name: "cert-unsaved", site: pub, path: "/__screens/cert-unsaved"},
		{name: "history", site: in, path: "/history"},
		{name: "admin-history", site: in, path: "/admin/history"},
		{name: "target", site: in, path: "/history/www.example.com?port=443", nojs: true},
		{name: "compare", site: in, path: "/compare?a=" + older + "&b=" + tlsR15},
		{name: "downloads", site: in, path: "/downloads"},
		{name: "downloads-empty", site: pub, path: "/downloads"},
		{name: "apidocs", site: in, path: "/admin/api"},
		{name: "about", site: pub, path: "/about"},
		{name: "privacy", site: pub, path: "/privacy", nojs: true},
		{name: "terms", site: pub, path: "/terms"},
		{name: "opt-out", site: pub, path: "/opt-out"},
		{name: "admin", site: in, path: "/admin"},
		{name: "audit", site: in, path: "/admin/audit"},
		{name: "login", site: in, path: "/__screens/login"},
		{name: "login-error", site: in, path: "/__screens/login-error"},
		{name: "error-404", site: pub, path: "/nope"},
		{name: "error-429", site: in, path: "/__screens/error-429"},
		{name: "report-tls", site: in, path: "/__screens/report-tls", print: true, pdf: reportTLS},
		{name: "report-compare", site: in, path: "/__screens/report-compare", print: true, pdf: reportCmp},
	}
}
