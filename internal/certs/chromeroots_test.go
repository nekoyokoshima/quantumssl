package certs_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/x509roots/fallback/bundle"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// chromeCommit is the Chromium commit of the pinned Chrome Root Store snapshot (DECISIONS D-084).
const chromeCommit = "9fff907a3d4b6615c200a6f5fca5edcdd307dc28"

// TestChromeRootStoreSnapshot checks the committed snapshot is intact: each certificate matches
// the SHA-256 recorded above it (the hashes from Chromium's root_store.textproto), and the
// header names the pinned commit. Refresh with tools/chromeroots.
func TestChromeRootStoreSnapshot(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("chrome_root_store.pem")
	require.NoError(t, err)
	n, commit := certs.ChromeRootStoreSize()
	assert.Equal(t, chromeCommit, commit)
	assert.Equal(t, 110, n, "95 trust_anchors + 15 additional_certs with tls_trust_anchor")

	var want string
	count := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	var block strings.Builder
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "# sha256 "):
			want = strings.Fields(line)[2]
		case line == "-----BEGIN CERTIFICATE-----":
			block.Reset()
			block.WriteString(line + "\n")
		case line == "-----END CERTIFICATE-----":
			block.WriteString(line + "\n")
			p, _ := pem.Decode([]byte(block.String()))
			require.NotNil(t, p)
			sum := sha256.Sum256(p.Bytes)
			assert.Equal(t, want, hex.EncodeToString(sum[:]))
			count++
		default:
			block.WriteString(line + "\n")
		}
	}
	assert.Equal(t, 110, count)
}

// bundleRoot returns a Mozilla bundle root matching f, parsed by QuantumSSL.
func bundleRoot(t *testing.T, f func(*x509.Certificate) bool) []byte {
	t.Helper()
	for r := range bundle.Roots() {
		c, err := x509.ParseCertificate(r.Certificate)
		if err == nil && f(c) {
			return r.Certificate
		}
	}
	t.Fatal("no matching root in the Mozilla bundle")
	return nil
}

// TestInChromeRootStore: a public root is in the snapshot; the fixture roots are not.
func TestInChromeRootStore(t *testing.T) {
	t.Parallel()
	r := testRules(t)
	isrg := bundleRoot(t, func(c *x509.Certificate) bool { return c.Subject.CommonName == "ISRG Root X1" })
	c, err := certs.Parse(isrg, r)
	require.NoError(t, err)
	assert.True(t, certs.InChromeRootStore(c))
	b, err := certs.ParseBytes("roots.pem", fixture(t, "roots.pem"), cliOpts)
	require.NoError(t, err)
	for _, der := range b.DER {
		c, err := certs.Parse(der, r)
		require.NoError(t, err)
		assert.False(t, certs.InChromeRootStore(c), c.Subject)
	}
}

// TestAnchorKind covers the R15 anchor classification and the assessment time (--as-of).
func TestAnchorKind(t *testing.T) {
	t.Parallel()
	cases := []struct {
		file string
		want rating.AnchorKind
	}{
		{"p256-intermediate.pem", rating.AnchorPrivate}, // test roots come from a --ca-bundle style anchor
		{"p256-root.pem", rating.AnchorPrivate},
		{"rsa3072.pem", rating.AnchorPrivate},
		{"mldsa87-leaf-only.pem", rating.AnchorUnknown}, // issuer missing
		{"selfsigned.pem", rating.AnchorUnknown},
		{"unknownca.pem", rating.AnchorUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()
			ev := assess(t, tc.file, "").Evidence()
			assert.Equal(t, tc.want, ev.AnchorKind)
			assert.True(t, testNow.Equal(ev.AssessedAt))
		})
	}
	// P-256 CA keys are listed with their subjects.
	ev := assess(t, "p256-intermediate.pem", "").Evidence()
	require.Len(t, ev.IntermediateSubjects, 1)
	assert.Contains(t, ev.IntermediateSubjects[0], "intermediate P-256")
	ev = assess(t, "p256-root.pem", "").Evidence()
	require.NotNil(t, ev.Root)
	assert.Equal(t, "P-256", ev.Root.Curve)
}

// TestR15_PublicRootUpload uses a real Chrome Root Store root with a P-256 key, uploaded on its
// own: public anchor, so R15 caps it before 15 March 2027 and makes it T from that date.
func TestR15_PublicRootUpload(t *testing.T) {
	t.Parallel()
	r := testRules(t)
	der := bundleRoot(t, func(c *x509.Certificate) bool {
		if c.PublicKeyAlgorithm != x509.ECDSA || c.NotAfter.Before(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)) {
			return false
		}
		pc, err := certs.Parse(c.Raw, r)
		return err == nil && pc.Key.Curve == "P-256" && certs.InChromeRootStore(pc)
	})
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{Bundle: true})
	require.NoError(t, err)
	eng, err := rating.Default()
	require.NoError(t, err)
	for _, tc := range []struct {
		at    time.Time
		grade string
	}{
		{time.Date(2027, 3, 14, 23, 59, 59, 0, time.UTC), "not T"},
		{time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC), "T"},
	} {
		a, err := certs.Assess(context.Background(), &certs.Bundle{Name: "root", DER: [][]byte{der}},
			certs.Options{Rules: r, Trust: ts, Now: func() time.Time { return tc.at }})
		require.NoError(t, err)
		ev := a.Evidence()
		require.Equal(t, rating.AnchorPublic, ev.AnchorKind)
		res, err := eng.RateCertificate(ev, rating.NIST)
		require.NoError(t, err)
		assert.Contains(t, res.CapIDs(), "R15")
		if tc.grade == "T" {
			assert.Equal(t, "T", res.Grade)
		} else {
			assert.NotEqual(t, "T", res.Grade)
		}
	}
}
