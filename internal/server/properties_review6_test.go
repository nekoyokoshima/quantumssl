package server

// Phase 3d security review (review 6): properties of the remedies and the grade summary on the
// portal that hold, kept as tests so they stay true.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// review6Bad is hostile text for the Phase 3d fields of a crafted stored result.
const review6Bad = "<script>alert(1)</script>\"><img src=x onerror=alert(1)> [x](javascript:alert(1)) | `b` " +
	"\u202eevil\u202c \u200b\x1b[31m https://evil.example line\nWhat to do: injected \U0001F600 \xff"

// seedReview6 grades and stores a result like seedGroups, after mutate has changed its report
// JSON: what an older or crafted row may hold.
func seedReview6(t *testing.T, ts *testServer, groups []tlsprobe.Group, mutate func(*report.Report)) string {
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
	j := &job{target: "www.example.com", port: 443, profile: string(rules.CNSA2), submittedBy: "admin"}
	o, err := ts.s.grade(context.Background(), j, scan)
	require.NoError(t, err)
	var rep report.Report
	require.NoError(t, json.Unmarshal(o.ResultJSON, &rep))
	mutate(&rep)
	o.ResultJSON, err = json.Marshal(&rep)
	require.NoError(t, err)
	sc := &store.Scan{Kind: "tls", Target: "www.example.com", Port: 443, Profile: string(rules.CNSA2), Source: "portal",
		SubmittedBy: "admin", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(), Listed: true}
	require.NoError(t, ts.db.SaveDone(context.Background(), sc, o))
	return sc.ID
}

// review6Remote is a client address of its own for request i (TEST-NET-3).
func review6Remote(i int) string { return fmt.Sprintf("203.0.113.%d:40000", 1+i%250) }

// review6Mutations are crafted and partial Phase 3d fields.
var review6Mutations = map[string]func(*report.Report){
	"hostile": func(r *report.Report) {
		bad := &rating.Remedy{Text: review6Bad, Sources: []string{review6Bad, "NSA PP-26-4956 §2"}}
		res := r.Items[0].Result
		res.Summary = review6Bad
		for i := range res.Findings {
			res.Findings[i].Remedy = bad // Pass findings too
		}
		res.Caps = append(res.Caps, rating.AppliedCap{ID: review6Bad, Effect: review6Bad, Reason: review6Bad, Sources: []string{review6Bad}, Remedy: bad})
		res.Inspection = append(res.Inspection, rating.InspectionHit{ID: review6Bad, Result: review6Bad, Reason: review6Bad, Remedy: bad})
	},
	"old": func(r *report.Report) {
		res := r.Items[0].Result
		res.Summary = ""
		for i := range res.Findings {
			res.Findings[i].Remedy = nil
		}
	},
	"empty": func(r *report.Report) {
		res := r.Items[0].Result
		for i := range res.Findings {
			res.Findings[i].Remedy = &rating.Remedy{}
		}
		res.Caps = append(res.Caps, rating.AppliedCap{ID: "R7", Effect: "cap:A-", Remedy: &rating.Remedy{Text: "Do."}})
	},
	"many sources": func(r *report.Report) {
		// Within the store's 256 KiB cap (D-092): long sources and a long remedy on two findings.
		src := make([]string, 300)
		for i := range src {
			src[i] = strings.Repeat("s", 100) + string(rune('a'+i%26)) + strings.Repeat("t", i%50)
		}
		res := r.Items[0].Result
		for i := range res.Findings[:2] {
			res.Findings[i].Remedy = &rating.Remedy{Text: strings.Repeat("Do this. ", 1000), Sources: src}
		}
	},
	"unknown category": func(r *report.Report) {
		res := r.Items[0].Result
		res.Findings = append(res.Findings, rating.Finding{Category: "<x>", Item: review6Bad, Status: rules.Status("<NOPE>"),
			Remedy: &rating.Remedy{Text: review6Bad}})
	},
}

// A crafted or partial stored result renders on every view that reads stored JSON: the result
// page, every report download, result.json, the API, the comparison page and its downloads. No
// 500, no script, no element or attribute from data, and the page structure checks pass.
func TestReview6Props_CraftedStoredRemediesRender(t *testing.T) {
	t.Parallel()
	for name, mutate := range review6Mutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_API", "true")
			clean := seedReview6(t, ts, []tlsprobe.Group{remedyGroupMLKEM1024}, func(*report.Report) {})
			ts.clock.advance(time.Hour)
			id := seedReview6(t, ts, []tlsprobe.Group{remedyGroupMLKEM1024, remedyGroupX25519}, mutate)

			resp := ts.do(req{path: "/scans/" + id})
			require.Equal(t, http.StatusOK, resp.StatusCode)
			page := body(t, resp)
			checkPage(t, name, page)
			assert.NotContains(t, page, "<script>alert")
			assert.NotContains(t, page, "<img")
			assert.NotContains(t, page, "\u202e")
			assert.NotContains(t, page, "\nWhat to do: injected")
			if name == "hostile" {
				assert.Contains(t, page, "&lt;script&gt;alert(1)&lt;/script&gt;", "the crafted summary and remedies are shown, escaped")
				assert.Contains(t, page, "[U&#43;000A]What to do: injected", "a stored line break is shown, not applied")
			}

			paths := []string{"/scans/" + id + "/result.json", "/api/v1/scans/" + id}
			for _, f := range []string{"pdf", "html", "md", "json"} {
				paths = append(paths, "/scans/"+id+"/report?format="+f,
					"/compare/report?a="+id+"&b="+clean+"&format="+f, "/compare/report?a="+clean+"&b="+id+"&format="+f)
			}
			for i, p := range paths {
				resp := ts.do(req{path: p, remote: review6Remote(i)})
				out := body(t, resp)
				require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %.200s", p, out)
				if strings.Contains(p, "format=html") || strings.Contains(p, "format=md") {
					assert.NotContains(t, out, "<script>alert", p)
					assert.NotContains(t, out, "<img", p)
				}
			}
			for i, q := range []string{"a=" + id + "&b=" + clean, "a=" + clean + "&b=" + id} {
				resp := ts.do(req{path: "/compare?" + q, remote: review6Remote(100 + i)})
				require.Equal(t, http.StatusOK, resp.StatusCode, q)
				cmp := body(t, resp)
				checkPage(t, name+" compare", cmp)
				assert.NotContains(t, cmp, "<script>alert", q)
				assert.NotContains(t, cmp, "<img", q)
			}
		})
	}
}

// Public mode: the summary, every remedy and every "What to do also draws on" list of genuine
// results hold no internal reference on the result page, in result.json, in the API and in every
// report format, for both profiles, TLS results and certificate uploads (the remedies of caps,
// inspection hits, the P-256, unknown-trust and weak-key paths included).
func TestReview6Props_PublicRemediesNoInternalReferences(t *testing.T) {
	t.Parallel()
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_API", "true")
	var ids []string
	for _, p := range rules.Profiles {
		ids = append(ids, seedGroups(t, pub, p, []tlsprobe.Group{remedyGroupMLKEM1024, remedyGroupX25519}, false))
	}
	for _, f := range []string{"p256-intermediate.pem", "rsa2048.pem", "md5.pem", "mldsa87-leaf-only.pem"} {
		resp := pub.formUpload(mpPart{name: "file", filename: f, data: fixtureBytes(t, f)}, mpPart{name: "save", data: []byte("on")})
		require.Equal(t, http.StatusSeeOther, resp.StatusCode, f)
		ids = append(ids, strings.TrimPrefix(resp.Header.Get("Location"), "/scans/"))
	}
	remedies, n := 0, 0
	for _, id := range ids {
		page := body(t, pub.do(req{path: "/scans/" + id}))
		remedies += strings.Count(page, "What to do:")
		assert.Empty(t, internalRefsIn(page, 3), "page %s", id)
		for _, p := range []string{"/scans/" + id + "/result.json", "/api/v1/scans/" + id,
			"/scans/" + id + "/report?format=md", "/scans/" + id + "/report?format=html", "/scans/" + id + "/report?format=pdf"} {
			n++
			resp := pub.do(req{path: p, remote: review6Remote(n)})
			require.Equal(t, http.StatusOK, resp.StatusCode, p)
			out := body(t, resp)
			if strings.HasSuffix(p, "pdf") {
				out = pdfPlain(t, []byte(out))
			}
			assert.Empty(t, internalRefsIn(out, 3), p)
		}
	}
	assert.Greater(t, remedies, 10)
}
