package store_test

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// put stores a scan in a final state: done (with an outcome) or error. mod changes the scan
// before it is inserted.
func put(t *testing.T, db *store.DB, status string, mod func(*store.Scan)) *store.Scan {
	t.Helper()
	ctx := context.Background()
	s := newScan()
	if mod != nil {
		mod(s)
	}
	require.NoError(t, db.CreateScan(ctx, s))
	switch status {
	case store.StatusQueued:
	case store.StatusRunning:
		require.NoError(t, db.StartScan(ctx, s.ID, s.CreatedAt))
	case store.StatusDone:
		require.NoError(t, db.StartScan(ctx, s.ID, s.CreatedAt))
		o := outcome(s.CreatedAt.Add(time.Minute))
		o.Certificates, o.Chains = nil, nil
		require.NoError(t, db.FinishScan(ctx, s.ID, o))
	case store.StatusError:
		require.NoError(t, db.FailScan(ctx, s.ID, "failed", s.CreatedAt))
	default:
		t.Fatalf("status %q", status)
	}
	return s
}

func ids(scans []store.Scan) []string {
	out := []string{}
	for _, s := range scans {
		out = append(out, s.ID)
	}
	return out
}

// TestVisibility checks the predicate for every combination of status, listed, expiry and
// opt-out, in both modes (plan §5).
func TestVisibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	_, err := db.AddOptOut(ctx, store.OptOut{Suffix: "optout.example", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	now := testNow.Add(time.Hour)

	for _, status := range []string{store.StatusQueued, store.StatusRunning, store.StatusDone, store.StatusError} {
		for _, listed := range []bool{true, false} {
			for _, expiry := range []string{"none", "future", "past", "now"} {
				for _, opted := range []bool{false, true} {
					name := fmt.Sprintf("%s/listed=%v/expiry=%s/optout=%v", status, listed, expiry, opted)
					t.Run(name, func(t *testing.T) {
						s := put(t, db, status, func(s *store.Scan) {
							s.Listed = listed
							switch expiry {
							case "future":
								s.ExpiresAt = now.Add(time.Second)
							case "past":
								s.ExpiresAt = now.Add(-time.Second)
							case "now":
								s.ExpiresAt = now
							}
							if opted {
								s.Target = "www.optout.example"
							}
						})
						live := expiry == "none" || expiry == "future"
						wantInternal := live && !opted
						wantPublic := wantInternal && listed && status == store.StatusDone
						got, err := db.Visible(ctx, s.ID, store.Visibility{Now: now})
						require.NoError(t, err)
						assert.Equal(t, wantInternal, got, "internal")
						got, err = db.Visible(ctx, s.ID, store.Visibility{Public: true, Now: now})
						require.NoError(t, err)
						assert.Equal(t, wantPublic, got, "public")
					})
				}
			}
		}
	}
	ok, err := db.Visible(ctx, "nope", store.Visibility{Now: now})
	require.NoError(t, err)
	assert.False(t, ok)
}

// The SQL suffix match and MatchSuffix agree, on label boundaries only.
func TestOptOutMatching(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	_, err := db.AddOptOut(ctx, store.OptOut{Suffix: "example.com", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	_, err = db.AddOptOut(ctx, store.OptOut{Suffix: "a_b.test", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"www.example.com", true},
		{"a.b.example.com", true},
		{"badexample.com", false},
		{"example.com.evil", false},
		{"xample.com", false},
		{"com", false},
		{"a_b.test", true},
		{"axb.test", false}, // '_' is not a wildcard
		{"x.a_b.test", true},
	} {
		s := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.SNI = tc.host, "" })
		vis, err := db.Visible(ctx, s.ID, store.Visibility{Now: testNow})
		require.NoError(t, err)
		assert.Equal(t, !tc.want, vis, tc.host)
		_, opted, err := db.OptedOut(ctx, tc.host)
		require.NoError(t, err)
		assert.Equal(t, tc.want, opted, tc.host)
	}
	// The SNI is matched on label boundaries too (review 4, R4-M1).
	for sni, want := range map[string]bool{"www.example.com": true, "badexample.com": false, "x.a_b.test": true, "axb.test": false} {
		s := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.SNI = "neutral.example.net", sni })
		vis, err := db.Visible(ctx, s.ID, store.Visibility{Now: testNow})
		require.NoError(t, err)
		assert.Equal(t, !want, vis, "SNI %s", sni)
	}
	// Certificate results are never matched: their target is a subject, not a host.
	c := put(t, db, store.StatusDone, func(s *store.Scan) { s.Kind, s.Target, s.Port, s.SNI = "cert", "www.example.com", 0, "" })
	vis, err := db.Visible(ctx, c.ID, store.Visibility{Now: testNow})
	require.NoError(t, err)
	assert.True(t, vis)
}

// AddOptOut deletes finished results in the same transaction and counts them (G33).
func TestAddOptOut_DeletesResults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	done := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target = "www.example.com" })
	failed := put(t, db, store.StatusError, func(s *store.Scan) { s.Target = "example.com" })
	running := put(t, db, store.StatusRunning, func(s *store.Scan) { s.Target = "example.com" })
	other := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.SNI = "example.org", "" })
	// Review 4, R4-M1: a result whose SNI is under the suffix is deleted too, whatever its target.
	bySNI := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.SNI = "shared.example.net", "secret.example.com" })

	n, err := db.AddOptOut(ctx, store.OptOut{Suffix: "example.com", Note: "asked by mail", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	assert.Equal(t, int64(3), n)
	for _, id := range []string{done.ID, failed.ID, bySNI.ID} {
		_, err := db.GetScan(ctx, id)
		require.ErrorIs(t, err, store.ErrNotFound)
	}
	for _, id := range []string{running.ID, other.ID} {
		_, err := db.GetScan(ctx, id)
		require.NoError(t, err)
	}
	rows, err := store.RawQuery(db, `SELECT COUNT(*) FROM findings WHERE scan_id = ?`, done.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"0"}, rows, "findings cascade")

	_, err = db.AddOptOut(ctx, store.OptOut{Suffix: "example.com", CreatedBy: "admin", CreatedAt: testNow})
	require.ErrorIs(t, err, store.ErrExists)

	list, err := db.OptOuts(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, store.OptOut{Suffix: "example.com", Note: "asked by mail", CreatedBy: "admin", CreatedAt: testNow}, list[0])

	// The running scan finishes later and is cleaned up by the retention job.
	o := outcome(testNow.Add(time.Minute))
	o.Certificates, o.Chains = nil, nil
	require.NoError(t, db.FinishScan(ctx, running.ID, o))
	n, err = db.DeleteOptedOut(ctx, 100)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)

	require.NoError(t, db.RemoveOptOut(ctx, "example.com"))
	require.ErrorIs(t, db.RemoveOptOut(ctx, "example.com"), store.ErrNotFound)
	_, opted, err := db.OptedOut(ctx, "example.com")
	require.NoError(t, err)
	assert.False(t, opted)
}

func TestHistory_Filters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	at := func(m int) time.Time { return testNow.Add(time.Duration(m) * time.Minute) }
	a := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.CreatedAt = "alpha.example", at(1) })
	b := put(t, db, store.StatusError, func(s *store.Scan) { s.Target, s.Profile, s.CreatedAt = "beta.example", "nist", at(2) })
	c := put(t, db, store.StatusDone, func(s *store.Scan) {
		s.Kind, s.Target, s.Port, s.SNI, s.Source, s.CreatedAt = "cert", "CN=alpha", 0, "", "cli", at(3)
	})
	d := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.Port, s.CreatedAt = "alpha.example", 8443, at(4) })
	pct := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.CreatedAt = "100%_\\x.example", at(5) })
	unlisted := put(t, db, store.StatusDone, func(s *store.Scan) { s.Target, s.Listed, s.CreatedAt = "alpha.example", false, at(6) })

	vis := store.Visibility{Now: at(10)}
	cases := []struct {
		name string
		f    store.HistoryFilter
		want []*store.Scan
	}{
		{"all internal", store.HistoryFilter{}, []*store.Scan{unlisted, pct, d, c, b, a}},
		{"public", store.HistoryFilter{Visibility: store.Visibility{Public: true, Now: at(10)}}, []*store.Scan{pct, d, c, a}},
		{"prefix", store.HistoryFilter{TargetPrefix: "alpha"}, []*store.Scan{unlisted, d, a}},
		{"prefix percent is literal", store.HistoryFilter{TargetPrefix: "100%_\\"}, []*store.Scan{pct}},
		{"prefix wildcard does not match", store.HistoryFilter{TargetPrefix: "%"}, nil},
		{"prefix underscore does not match", store.HistoryFilter{TargetPrefix: "_lpha"}, nil},
		{"target and port", store.HistoryFilter{Target: "alpha.example", Port: 443}, []*store.Scan{unlisted, a}},
		{"kind", store.HistoryFilter{Kind: "cert"}, []*store.Scan{c}},
		{"grade", store.HistoryFilter{Grade: "A", Target: "alpha.example"}, []*store.Scan{unlisted, d, a}},
		{"profile", store.HistoryFilter{Profile: "nist"}, []*store.Scan{b}},
		{"status", store.HistoryFilter{Status: store.StatusError}, []*store.Scan{b}},
		{"source", store.HistoryFilter{Source: "cli"}, []*store.Scan{c}},
		{"from inclusive, to exclusive", store.HistoryFilter{From: at(2), To: at(4)}, []*store.Scan{c, b}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.f
			if f.Now.IsZero() {
				f.Visibility = vis
			}
			f.Limit = 100
			got, next, err := db.History(ctx, f)
			require.NoError(t, err)
			assert.Nil(t, next)
			want := []string{}
			for _, s := range tc.want {
				want = append(want, s.ID)
			}
			assert.Equal(t, want, ids(got))
		})
	}
	for _, l := range []int{0, -1, 10001} {
		_, _, err := db.History(ctx, store.HistoryFilter{Limit: l})
		require.ErrorIs(t, err, store.ErrBadLimit)
	}
}

// Keyset paging returns every row once, also when many rows share one created_at.
func TestHistory_PagingEqualTimes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	var all []string
	for i := range 23 {
		s := put(t, db, store.StatusDone, func(s *store.Scan) {
			s.Target = "host" + strconv.Itoa(i) + ".example"
			s.CreatedAt = testNow.Add(time.Duration(i/5) * time.Second) // five rows per timestamp
		})
		all = append(all, s.ID)
	}
	// Expected order: created_at desc, then id desc.
	byID := map[string]int{}
	for i, id := range all {
		byID[id] = i / 5
	}
	sort.Slice(all, func(i, j int) bool {
		if byID[all[i]] != byID[all[j]] {
			return byID[all[i]] > byID[all[j]]
		}
		return all[i] > all[j]
	})
	var got []string
	var after *store.Cursor
	pages := 0
	for {
		page, next, err := db.History(ctx, store.HistoryFilter{Visibility: store.Visibility{Now: testNow}, Limit: 4, After: after})
		require.NoError(t, err)
		got = append(got, ids(page)...)
		pages++
		if next == nil {
			break
		}
		after = next
	}
	assert.Empty(t, cmp.Diff(all, got))
	assert.Equal(t, 6, pages)
}

func TestTrustAnchors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	a := store.TrustAnchor{SHA256: "aa", PEM: "pem-a", Subject: "CN=Root A", Label: "corp", AddedBy: "admin", AddedAt: testNow}
	b := store.TrustAnchor{SHA256: "bb", PEM: "pem-b", Subject: "CN=Root B", Label: "lab", AddedBy: "admin", AddedAt: testNow.Add(time.Minute)}
	n, err := db.AddTrustAnchors(ctx, []store.TrustAnchor{a, b})
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)
	n, err = db.AddTrustAnchors(ctx, []store.TrustAnchor{a})
	require.NoError(t, err)
	assert.Equal(t, int64(0), n, "already stored")
	list, err := db.TrustAnchors(ctx)
	require.NoError(t, err)
	assert.Equal(t, []store.TrustAnchor{a, b}, list)
	require.NoError(t, db.RemoveTrustAnchor(ctx, "aa"))
	require.ErrorIs(t, db.RemoveTrustAnchor(ctx, "aa"), store.ErrNotFound)
	list, err = db.TrustAnchors(ctx)
	require.NoError(t, err)
	assert.Equal(t, []store.TrustAnchor{b}, list)
}
