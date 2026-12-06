package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Review 4, R4-M1 (owner's decision): a server whose leaf certificate names a host under an
// opt-out suffix gets no stored result, whatever name reached it. Here alt.example.com is not
// opted out, but it reaches the same server, whose certificate names www.example.com.
func TestReview4Fix_LeafSANOptedOut(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.roomy()
	_, err := e.db.AddOptOut(context.Background(), store.OptOut{Suffix: "www.example.com", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	resp, out := e.apiScanJSON(`{"host":"alt.example.com","profile":"nist"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, "the name itself is not opted out")
	id := out["id"].(string)
	sc := e.wait(id)
	assert.Equal(t, store.StatusError, sc.Status, "not stored as a result")
	assert.Equal(t, optOutMessage, sc.Error, "the visitor sees the neutral opt-out message")
	assert.Empty(t, sc.ResultJSON)
	has, err := e.db.HasProbe(context.Background(), id)
	require.NoError(t, err)
	assert.False(t, has, "no probe is kept")
	page := body(t, e.do(req{path: "/scans/" + id}))
	assert.Contains(t, page, optOutMessage)
	assert.Equal(t, http.StatusNotFound, e.do(req{path: "/history/alt.example.com"}).StatusCode, "not listed")
	assert.Contains(t, e.auditActions(), "scan.refused_target")
}

// Review 4 (owner's decision): admin notes and anchor labels get the certificate display
// cleaning, so no control, format or invisible character is stored.
func TestReview4Fix_AdminTextCleaned(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	resp := ts.do(req{method: http.MethodPost, path: "/admin/optout", headers: bearer(testOpsToken),
		form: url.Values{"suffix": {"opted.example"}, "note": {"asked \u202eby\u202c mail\u200bㅤ \x07"}}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	list, err := ts.db.OptOuts(context.Background())
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "asked by mail", list[0].Note)

	caPEM, _, _ := corpPKI(t)
	require.Equal(t, http.StatusSeeOther, ts.postAnchors(caPEM, "Corp\u202e root\u034f").StatusCode)
	anchors, err := ts.db.TrustAnchors(context.Background())
	require.NoError(t, err)
	require.Len(t, anchors, 1)
	assert.Equal(t, "Corp root", anchors[0].Label)
	assert.Equal(t, http.StatusBadRequest, ts.postAnchors(caPEM, "\u200bㅤ").StatusCode, "nothing visible left")
}

// Review 4 (owner's decision): anchor changes run one at a time and each rebuilds the trust
// store from the database, so concurrent adds and removes always end with the store matching
// the stored anchors.
func TestReview4Fix_AnchorChangesSerialised(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	var cas [][]byte
	for range 6 {
		ca, _, _ := corpPKI(t)
		cas = append(cas, ca)
	}
	var wg sync.WaitGroup
	for i, ca := range cas {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.Equal(t, http.StatusSeeOther, ts.postAnchors(ca, "ca"+strings.Repeat("x", i)).StatusCode)
		}()
	}
	wg.Wait()
	anchors, err := ts.db.TrustAnchors(context.Background())
	require.NoError(t, err)
	require.Len(t, anchors, 6)
	for i, a := range anchors {
		if i%2 == 0 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ts.do(req{method: http.MethodPost, path: "/admin/anchors/" + a.SHA256 + "/remove", form: url.Values{}, headers: bearer(testOpsToken)})
			}()
		}
	}
	wg.Wait()
	left, err := ts.db.TrustAnchors(context.Background())
	require.NoError(t, err)
	require.Len(t, left, 3)
	want := map[string]bool{}
	for _, a := range left {
		want[a.SHA256] = true
	}
	got := map[string]bool{}
	for _, a := range ts.s.eng().Trust.Anchors() {
		if strings.HasPrefix(a.Label, anchorLabelPrefix) {
			got[a.Cert.SHA256] = true
		}
	}
	assert.Equal(t, want, got, "the trust store holds exactly the stored anchors")
}
