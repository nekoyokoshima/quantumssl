package server

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// seedGroups grades and stores a TLS 1.3 result for www.example.com with the given groups and the
// P-384 fixture chain. strip removes what Phase 3d added, as for a result stored before it.
func seedGroups(t *testing.T, ts *testServer, profile rules.Profile, groups []tlsprobe.Group, strip bool) string {
	t.Helper()
	scan := &tlsprobe.Result{
		Target: "www.example.com:443", Address: "8.8.8.8:443",
		Protocols: []tlsprobe.Protocol{{ID: "tls1.3", Supported: true}},
		Groups:    groups,
		Suites: []tlsprobe.ProtocolSuites{{Protocol: "tls1.3", Suites: []tlsprobe.SuiteInfo{
			{Code: 0x1302, Name: "TLS_AES_256_GCM_SHA384", Kex: "tls13", Cipher: "AES-256-GCM"}}}},
		Chain:  mustBundle(t, "p384.pem").DER,
		Chains: []tlsprobe.CollectedChain{{Kind: tlsprobe.ChainBrowser, Source: "chrome probe", Chain: mustBundle(t, "p384.pem").DER}},
	}
	j := &job{target: "www.example.com", port: 443, profile: string(profile), submittedBy: "admin"}
	o, err := ts.s.grade(context.Background(), j, scan)
	require.NoError(t, err)
	if strip {
		var rep report.Report
		require.NoError(t, json.Unmarshal(o.ResultJSON, &rep))
		for i := range rep.Items {
			if res := rep.Items[i].Result; res != nil {
				res.Summary = ""
				for k := range res.Findings {
					res.Findings[k].Remedy = nil
				}
				for k := range res.Caps {
					res.Caps[k].Remedy = nil
				}
				for k := range res.Inspection {
					res.Inspection[k].Remedy = nil
				}
			}
		}
		o.ResultJSON, err = json.Marshal(&rep)
		require.NoError(t, err)
	}
	sc := &store.Scan{Kind: "tls", Target: "www.example.com", Port: 443, Profile: string(profile), Source: "portal",
		SubmittedBy: "admin", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(), Listed: true}
	require.NoError(t, ts.db.SaveDone(context.Background(), sc, o))
	return sc.ID
}

var (
	remedyGroupMLKEM1024 = tlsprobe.Group{Code: 0x0202, Name: "MLKEM1024", Via: "hrr", Recognised: true}
	remedyGroupX25519    = tlsprobe.Group{Code: 0x001D, Name: "x25519", Via: "hrr", Recognised: true}
)

// storedResult reads a stored result back for the expectations.
func storedResult(t *testing.T, ts *testServer, id string) *report.Report {
	t.Helper()
	sc, err := ts.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	var rep report.Report
	require.NoError(t, json.Unmarshal(sc.ResultJSON, &rep))
	return &rep
}

// TestResultPage_Remedies checks plan §7.1: the summary under the badge, "What to fix", one
// "What to do" per finding to act on and per cap or inspection hit, none on passing items, and the
// remedy's sources.
func TestResultPage_Remedies(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"internal", "public"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := newUploadServer(t, "QUANTUMSSL_MODE", mode)
			id := seedGroups(t, ts, rules.CNSA2, []tlsprobe.Group{remedyGroupMLKEM1024, remedyGroupX25519}, false)
			it := storedResult(t, ts, id).Items[0]
			require.NotNil(t, it.Result, it.Error)
			res := it.Result
			require.NotEmpty(t, res.Summary)
			var cookies []*http.Cookie
			if mode == "internal" {
				cookies = []*http.Cookie{ts.login(testAdminToken)}
			}
			page := body(t, ts.do(req{path: "/scans/" + id, cookies: cookies}))
			checkPage(t, "result with remedies", page)

			assert.Contains(t, page, `<h2 id="h-find">What to fix</h2>`)
			grade := page[strings.Index(page, `aria-label="Grade"`):strings.Index(page, `How the score adds up`)]
			assert.Contains(t, grade, html.EscapeString(res.Summary), "the summary is in the grade card")

			want := len(res.Caps) + len(res.Inspection)
			for _, f := range res.Findings {
				if f.Status != rules.Pass {
					require.NotNil(t, f.Remedy, f.Item)
					assert.Contains(t, page, html.EscapeString(f.Remedy.Text))
					want++
				}
			}
			assert.Equal(t, want, strings.Count(page, "<strong>What to do:</strong>"))
			if i := strings.Index(page, "Show passing items"); i >= 0 {
				passing := page[i:]
				passing = passing[:strings.Index(passing, "</details>")]
				assert.NotContains(t, passing, "What to do")
			}
			// One source list per finding, and "What to do also draws on" with only what the
			// remedy adds (owner's checkpoint review, point 3): x25519 cites advisory §1 and IR
			// 8547; its remedy adds advisory §2.
			assert.Contains(t, page, "Source: NSA PP-26-4956 §1; NIST IR 8547 final (October 2026). What to do also draws on: NSA PP-26-4956 §2</p>")
			assert.NotContains(t, page, "Based on:")
			assert.Contains(t, page, "Remove x25519 from the key exchange list")
			assert.Empty(t, internalRefsIn(page, 3))
		})
	}
}

// TestResultPage_OldResult checks G66: a result stored before Phase 3d keeps the heading
// "Findings", has no "What to do" and no summary.
func TestResultPage_OldResult(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	id := seedGroups(t, ts, rules.CNSA2, []tlsprobe.Group{remedyGroupMLKEM1024, remedyGroupX25519}, true)
	page := body(t, ts.do(req{path: "/scans/" + id}))
	checkPage(t, "old result", page)
	assert.Contains(t, page, `<h2 id="h-find">Findings</h2>`)
	assert.NotContains(t, page, "What to do")
	assert.NotContains(t, page, "What to fix")
	for _, f := range []string{"html", "md"} {
		rep := body(t, ts.do(req{path: "/scans/" + id + "/report?format=" + f}))
		assert.NotContains(t, rep, "What to do", f)
	}
}

// TestComparePage_Remedies checks plan §7.1: the "New" group says what to do; no other group does.
func TestComparePage_Remedies(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	older := seedGroups(t, ts, rules.CNSA2, []tlsprobe.Group{remedyGroupMLKEM1024}, false)
	ts.clock.advance(time.Hour)
	newer := seedGroups(t, ts, rules.CNSA2, []tlsprobe.Group{remedyGroupMLKEM1024, remedyGroupX25519}, false)
	page := body(t, ts.do(req{path: "/compare?a=" + newer + "&b=" + older}))
	checkPage(t, "compare with new findings", page)
	assert.Equal(t, 1, strings.Count(page, `<th scope="col">What to do</th>`), "the New group only")
	newGroup := page[strings.Index(page, `aria-label="Findings new"`):strings.Index(page, `aria-label="Findings changed"`)]
	assert.Contains(t, newGroup, "Remove x25519 from the key exchange list")
	for _, f := range []string{"md", "html"} {
		rep := body(t, ts.do(req{path: "/compare/report?a=" + newer + "&b=" + older + "&format=" + f}))
		assert.Contains(t, rep, "Remove x25519 from the key exchange list", f)
	}
}

// TestAPI_Remedies checks plan §7.3: the API's result carries the summary and the remedies.
func TestAPI_Remedies(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	id := seedGroups(t, ts, rules.NIST, []tlsprobe.Group{remedyGroupMLKEM1024, remedyGroupX25519}, false)
	resp := ts.do(req{path: "/api/v1/scans/" + id, headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var got struct {
		Result struct {
			Items []struct {
				Result struct {
					Summary  string `json:"summary"`
					Findings []struct {
						Status string `json:"status"`
						Remedy *struct {
							Text    string   `json:"text"`
							Sources []string `json:"sources"`
						} `json:"remedy"`
					} `json:"findings"`
				} `json:"result"`
			} `json:"items"`
		} `json:"result"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	require.Len(t, got.Result.Items, 1)
	res := got.Result.Items[0].Result
	assert.NotEmpty(t, res.Summary)
	n := 0
	for _, f := range res.Findings {
		if f.Status == string(rules.Pass) {
			assert.Nil(t, f.Remedy)
			continue
		}
		require.NotNil(t, f.Remedy)
		assert.NotEmpty(t, f.Remedy.Sources)
		n++
	}
	assert.Positive(t, n)
}

// TestCertResultPage_Remedies checks the certificate result page: summary, "What to fix" and
// what to do (plan §7.1).
func TestCertResultPage_Remedies(t *testing.T) {
	t.Parallel()
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	resp := pub.formUpload(mpPart{name: "file", filename: "rsa2048.pem", data: fixtureBytes(t, "rsa2048.pem")}, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	page := body(t, pub.do(req{path: resp.Header.Get("Location")}))
	checkPage(t, "certificate result with remedies", page)
	assert.Contains(t, page, `<h2 id="h-find">What to fix</h2>`)
	assert.Contains(t, page, "Graded on score: ")
	assert.Contains(t, page, "<strong>What to do:</strong>")
}
