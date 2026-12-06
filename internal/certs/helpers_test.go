package certs_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// testNow pins the clock (spec/TESTING.md §6). Fixtures are valid 2026-01-01 to 2036-01-01.
var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func fixedClock() time.Time { return testNow }

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "certs", name)) // #nosec G304 -- test fixture path
	require.NoError(t, err)
	return b
}

func testRules(t *testing.T) *rules.Rules {
	t.Helper()
	r, err := rules.Load()
	require.NoError(t, err)
	return r
}

// testTrust trusts only the fixture roots: no Mozilla bundle, no system store.
func testTrust(t *testing.T) *certs.TrustStore {
	t.Helper()
	ts, err := certs.NewTrustStore(testRules(t), certs.TrustOptions{
		Extra: []certs.ExtraAnchors{{Label: "test roots", PEM: fixture(t, "roots.pem")}},
	})
	require.NoError(t, err)
	return ts
}

func assess(t *testing.T, name, hostname string) *certs.Assessment {
	t.Helper()
	b, err := certs.ParseBytes(name, fixture(t, name), certs.ParseOptions{MaxBytes: certs.CLIMaxBytes, MaxCerts: certs.CLIMaxCerts})
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: testTrust(t), Hostname: hostname, Now: fixedClock})
	require.NoError(t, err)
	return a
}

func testRulesF(f *testing.F) *rules.Rules {
	f.Helper()
	r, err := rules.Load()
	if err != nil {
		f.Fatal(err)
	}
	return r
}
