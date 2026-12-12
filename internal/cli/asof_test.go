package cli_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/x509roots/fallback/bundle"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/cli"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// chromeP256Root writes a real Chrome Root Store root with an ECDSA P-256 key (from the pinned
// Mozilla bundle) to a file: a public anchor for R15.
func chromeP256Root(t *testing.T) string {
	t.Helper()
	r := rules.MustLoad()
	for br := range bundle.Roots() {
		c, err := x509.ParseCertificate(br.Certificate)
		if err != nil || c.PublicKeyAlgorithm != x509.ECDSA || c.NotAfter.Before(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)) {
			continue
		}
		pc, err := certs.Parse(br.Certificate, r)
		if err != nil || pc.Key.Curve != "P-256" || !certs.InChromeRootStore(pc) {
			continue
		}
		p := filepath.Join(t.TempDir(), "p256-public-root.pem")
		require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: br.Certificate}), 0o600))
		return p
	}
	t.Fatal("no P-256 Chrome Root Store root in the Mozilla bundle")
	return ""
}

func hasCap(t *testing.T, stdout, id string) bool {
	t.Helper()
	rep := decode(t, stdout)
	require.Len(t, rep.Items, 1)
	return strings.Contains(strings.Join(rep.Items[0].Result.CapIDs(), ","), id)
}

// TestAsOf_R15 runs `cert --as-of` on both sides of 15 March 2027 (00:00:00 UTC) for a public
// P-256 root and for a chain with a P-256 intermediate under a private anchor (--ca-bundle).
func TestAsOf_R15(t *testing.T) {
	t.Parallel()
	public := chromeP256Root(t)
	cases := []struct {
		name, asOf, file string
		bundle           bool
		grade            string // nist
		r15              bool
	}{
		{"public root, day before", "2027-03-14", public, false, "C", true},
		{"public root, last second before", "2027-03-14T23:59:59Z", public, false, "C", true},
		{"public root, on the date", "2027-03-15", public, false, "T", true},
		{"public root, after (other zone)", "2027-03-15T09:00:00+09:00", public, false, "T", true},
		{"private anchor, before", "2027-03-14", fx("p256-intermediate.pem"), true, "C", false},
		{"private anchor, after", "2027-03-16", fx("p256-intermediate.pem"), true, "C", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := []string{"cert", "--profile", "nist", "--format", "json", "--as-of", tc.asOf}
			if tc.bundle {
				args = append(args, "--ca-bundle", fx("roots.pem"))
			}
			r := runCLI(t, nil, false, append(args, tc.file)...)
			require.Equal(t, cli.ExitOK, r.code, r.stderr)
			rep := decode(t, r.stdout)
			assert.True(t, rep.AsOfOverride)
			assert.Equal(t, tc.grade, rep.Items[0].Result.Grade)
			assert.Equal(t, tc.r15, hasCap(t, r.stdout, "R15"))
			if !tc.r15 {
				assert.Contains(t, strings.Join(rep.Items[0].Result.Notes, " "), "Note: an ECDSA P-256 CA key")
			}
		})
	}
}

func TestAsOf_Header(t *testing.T) {
	t.Parallel()
	r := runCLI(t, nil, false, "cert", "--format", "text", "--as-of", "2027-03-15", "--ca-bundle", fx("roots.pem"), fx("p256-intermediate.pem"))
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	assert.Contains(t, r.stdout, "Assessed as of 2027-03-15T00:00:00Z (--as-of)")
	assert.Contains(t, r.stdout, "Deadline: 15 March 2027 (Chrome, Microsoft Edge and Apple, today)")
	r = runCLI(t, nil, false, "cert", "--format", "md", "--ca-bundle", fx("roots.pem"), fx("p256-intermediate.pem"))
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	assert.Contains(t, r.stdout, "Assessed as of 2026-12-04T12:00:00Z.")
	assert.Contains(t, r.stdout, "in 101 days")
	assert.Contains(t, r.stdout, "may move earlier")
}

func TestAsOf_Invalid(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"cert", "--as-of", "15/03/2027", fx("rsa3072.pem")},
		{"cert", "--as-of", "2027-03-15", "--check-revocation", fx("rsa3072.pem")},
		{"tls", "--i-am-authorized", "--yes", "--as-of", "tomorrow", "127.0.0.1:1"},
	} {
		r := runCLI(t, nil, false, args...)
		assert.Equal(t, cli.ExitInvalidInput, r.code, strings.Join(args, " "))
		assert.Contains(t, r.stderr, "--as-of")
	}
}
