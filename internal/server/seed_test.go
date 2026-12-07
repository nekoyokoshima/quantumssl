package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// TestSeedPortalData fills a data directory with finished results so the pages can be looked at
// locally (docs: PROGRESS "Look at the pages"). It only runs when QUANTUMSSL_SEED_DIR is set and
// never touches the network: the TLS results are graded from fixture chains, the certificate
// results are uploads of fixtures, and no scan is left queued (a queued scan would be vetted and
// run against the real host at the next start).
func TestSeedPortalData(t *testing.T) {
	dir := os.Getenv("QUANTUMSSL_SEED_DIR")
	if dir == "" {
		t.Skip("set QUANTUMSSL_SEED_DIR to seed a data directory for a local look at the pages")
	}
	cfg, _, err := LoadConfig([]string{"QUANTUMSSL_MODE=public", "QUANTUMSSL_PAGES_DIR=" + testPages, "QUANTUMSSL_ADMIN_TOKEN=" + testAdminToken,
		"QUANTUMSSL_PUBLIC_HOSTNAME=127.0.0.1", "QUANTUMSSL_ADMIN_CIDRS=127.0.0.0/8"}, Overrides{})
	require.NoError(t, err)
	db, err := store.Open(context.Background(), dir, store.Options{})
	require.NoError(t, err)
	defer db.Close()
	roots := fixtureBytes(t, "roots.pem")
	s, err := New(cfg, db, Options{Logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
		Trust: func(to *certs.TrustOptions) {
			to.Extra = append(to.Extra, certs.ExtraAnchors{Label: "QuantumSSL test roots", PEM: roots})
		}})
	require.NoError(t, err)
	ts := &testServer{t: t, s: s, h: s.Handler(), db: db, dir: dir, clock: &fakeClock{now: time.Now().UTC()}}
	big := Rate{Per: 10000, Period: time.Hour, Burst: 10000}
	s.user, s.ip = newLimiter(big, time.Now), newLimiter(big, time.Now)
	ts.addOpsToken()

	out := map[string]string{
		"TLS, CNSA 2.0 (ML-DSA chain, Also served)": seedTLSWithChains(t, ts, rules.CNSA2),
		"TLS, NIST (P-384 chain, deadlines)":        seedTLSWithChains(t, ts, rules.NIST),
	}
	for _, f := range []struct{ label, file string }{
		{"Upload, R15 Chrome warning (P-256 intermediate)", "p256-intermediate.pem"},
		{"Upload, leaf only (issuer missing, UNKNOWN)", "mldsa87-leaf-only.pem"},
		{"Upload, ML-DSA-87 chain", "mldsa87.pem"},
	} {
		resp := ts.apiUpload(mpPart{name: "file", filename: f.file, data: fixtureBytes(t, f.file)}, mpPart{name: "save", data: []byte("true")})
		require.Equal(t, http.StatusCreated, resp.StatusCode, f.file)
		var r map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&r))
		out[f.label] = r["id"].(string)
	}
	failed := &store.Scan{Kind: "tls", Target: "unreachable.example.org", Port: 443, Profile: "cnsa2", Source: "portal",
		SubmittedBy: "anonymous", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: time.Now(), Listed: true}
	require.NoError(t, db.CreateScan(context.Background(), failed))
	require.NoError(t, db.StartScan(context.Background(), failed.ID, time.Now()))
	require.NoError(t, db.FailScan(context.Background(), failed.ID, "Could not connect to unreachable.example.org:443.", time.Now()))
	out["Failed scan (fixed error sentence)"] = failed.ID
	for label, id := range out {
		t.Logf("seeded: %-50s http://127.0.0.1:8080/scans/%s", label, id)
	}
}
