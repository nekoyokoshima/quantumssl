package assess_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func fixtures() string { return filepath.Join("..", "certs", "testdata", "certs") }

func newEngine(t *testing.T) *assess.Engine {
	t.Helper()
	r := rules.MustLoad()
	re, err := rating.Default()
	require.NoError(t, err)
	roots, err := os.ReadFile(filepath.Join(fixtures(), "roots.pem"))
	require.NoError(t, err)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "test roots", PEM: roots}}})
	require.NoError(t, err)
	return &assess.Engine{Rules: r, Rating: re, Trust: ts}
}

func bundle(t *testing.T, name string) *certs.Bundle {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtures(), name))
	require.NoError(t, err)
	b, err := certs.ParseBytes(name, data, certs.ParseOptions{MaxBytes: certs.PortalMaxBytes, MaxCerts: certs.PortalMaxCerts})
	require.NoError(t, err)
	return b
}

func opts() assess.Options { return assess.Options{Now: func() time.Time { return testNow }} }

// The grades match internal/cli/testdata/golden/cert_grades.golden.
func TestGradeCert(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	cases := []struct {
		name, file string
		profile    rules.Profile
		grade      string
	}{
		{"cnsa2/mldsa87", "mldsa87.pem", rules.CNSA2, "A+"},
		{"nist/mldsa87", "mldsa87.pem", rules.NIST, "A+"},
		{"cnsa2/p384", "p384.pem", rules.CNSA2, "C"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			it, res := e.GradeCert(context.Background(), tc.file, bundle(t, tc.file), tc.profile, opts())
			require.NotNil(t, res)
			assert.Equal(t, tc.grade, res.Grade)
			assert.Same(t, res, it.Result)
			assert.Equal(t, tc.file, it.Source)
			assert.Empty(t, it.Error)
		})
	}
}

func TestGradeCert_Error(t *testing.T) {
	t.Parallel()
	it, res := newEngine(t).GradeCert(context.Background(), "empty", &certs.Bundle{Name: "empty"}, rules.CNSA2, opts())
	assert.Nil(t, res)
	assert.NotEmpty(t, it.Error)
}

func TestGradeTLS_NotCollected(t *testing.T) {
	t.Parallel()
	it, res := newEngine(t).GradeTLS(context.Background(), "h:443", &tlsprobe.Result{Target: "h"}, rules.CNSA2, opts())
	assert.Nil(t, res)
	assert.Equal(t, "h:443", it.Source)
	assert.Nil(t, it.Result)
}

func TestGradeTLS_UnparsableChain(t *testing.T) {
	t.Parallel()
	bad := [][]byte{[]byte("not a certificate")}
	scan := &tlsprobe.Result{Target: "h", Chain: bad, Chains: []tlsprobe.CollectedChain{{Kind: tlsprobe.ChainAny, Source: "t", Chain: bad}}}
	_, res := newEngine(t).GradeTLS(context.Background(), "h:443", scan, rules.CNSA2, opts())
	assert.Nil(t, res)
}

// A server with an ML-DSA chain and a classical chain: cnsa2 grades the ML-DSA chain and reports
// the browser chain under "Also served"; a chain identical to another is reported as "same as".
func TestGradeTLS_Chains(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	mldsa := bundle(t, "mldsa87.pem").DER
	p384 := bundle(t, "p384.pem").DER
	scan := &tlsprobe.Result{
		Target:    "h",
		Protocols: []tlsprobe.Protocol{{ID: "tls1.3", Supported: true}},
		Groups:    []tlsprobe.Group{{Code: 0x0202, Name: "MLKEM1024", Via: "hrr", Recognised: true}},
		Suites: []tlsprobe.ProtocolSuites{{Protocol: "tls1.3", Suites: []tlsprobe.SuiteInfo{
			{Code: 0x1302, Name: "TLS_AES_256_GCM_SHA384", Kex: "tls13", Cipher: "AES-256-GCM"},
		}}},
		Chain: mldsa,
		Chains: []tlsprobe.CollectedChain{
			{Kind: tlsprobe.ChainMLDSA, Source: "ml-dsa probe", Chain: mldsa},
			{Kind: tlsprobe.ChainBrowser, Source: "chrome probe", Chain: p384},
			{Kind: tlsprobe.ChainClassical, Source: "classical probe", Chain: p384, SameAs: tlsprobe.ChainBrowser},
			{Kind: tlsprobe.ChainAny, Source: "any probe", Chain: mldsa},
			{Kind: "broken", Source: "x", Chain: [][]byte{[]byte("junk")}},
		},
	}
	it, res := e.GradeTLS(context.Background(), "h:443", scan, rules.CNSA2, assess.Options{Hostname: "h", Now: opts().Now})
	require.NotNil(t, res, it.Error)
	assert.Equal(t, tlsprobe.ChainMLDSA, it.ChainKind)
	require.Len(t, it.AlsoServed, 3)
	assert.Equal(t, tlsprobe.ChainBrowser, it.AlsoServed[0].Kind)
	assert.Empty(t, it.AlsoServed[0].SameAs)
	assert.NotEmpty(t, it.AlsoServed[0].Chain)
	assert.Equal(t, tlsprobe.ChainBrowser, it.AlsoServed[1].SameAs)
	assert.Equal(t, tlsprobe.ChainMLDSA, it.AlsoServed[2].SameAs)

	it, res = e.GradeTLS(context.Background(), "h:443", scan, rules.NIST, opts())
	require.NotNil(t, res)
	assert.Equal(t, tlsprobe.ChainBrowser, it.ChainKind)
}

func TestCheckName(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "a", assess.CheckName("a", "b", "c"))
	assert.Equal(t, "b", assess.CheckName("", "b", "c"))
	assert.Equal(t, "c", assess.CheckName("", "", "c"))
}

func TestProbeTLS_Error(t *testing.T) {
	t.Parallel()
	_, err := assess.ProbeTLS(context.Background(), tlsprobe.Target{Host: "h", Port: 443}, tlsprobe.Options{
		Rules: rules.MustLoad(), Timeout: time.Second, Concurrency: 1, Rate: 10, Now: opts().Now,
		Dialer: failDialer{},
	})
	require.Error(t, err)
}

type failDialer struct{}

func (failDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("connection refused")
}

// countTransport counts requests and fails each one.
type countTransport struct{ n atomic.Int64 }

func (c *countTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("no network")
}

// One revocation checker per grading (review H2, A5): the per-scan budget covers the graded
// chain and every "Also served" chain, and the next grading starts a new budget.
func TestGradeTLS_RevocationBudgetPerGrading(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	mldsa, p384 := bundle(t, "mldsa87.pem").DER, bundle(t, "p384.pem").DER
	scan := &tlsprobe.Result{
		Target: "h", Protocols: []tlsprobe.Protocol{{ID: "tls1.3", Supported: true}},
		Groups: []tlsprobe.Group{{Code: 0x0202, Name: "MLKEM1024", Via: "hrr", Recognised: true}},
		Suites: []tlsprobe.ProtocolSuites{{Protocol: "tls1.3", Suites: []tlsprobe.SuiteInfo{
			{Code: 0x1302, Name: "TLS_AES_256_GCM_SHA384", Kex: "tls13", Cipher: "AES-256-GCM"},
		}}},
		Chain: mldsa,
		Chains: []tlsprobe.CollectedChain{
			{Kind: tlsprobe.ChainMLDSA, Source: "ml-dsa probe", Chain: mldsa},
			{Kind: tlsprobe.ChainBrowser, Source: "chrome probe", Chain: p384},
		},
	}
	ct := &countTransport{}
	o := opts()
	o.Revocation = &certs.RevocationConfig{Client: &http.Client{Transport: ct}, PerScan: 1}
	it, res := e.GradeTLS(context.Background(), "h:443", scan, rules.CNSA2, o)
	require.NotNil(t, res, it.Error)
	assert.Equal(t, int64(1), ct.n.Load(), "one budget for both chains")
	require.Len(t, it.AlsoServed, 1)
	_, res = e.GradeTLS(context.Background(), "h:443", scan, rules.CNSA2, o)
	require.NotNil(t, res)
	assert.Equal(t, int64(2), ct.n.Load(), "a new grading, a new budget")
}

// Review H1: revocation without a client is refused, not served by a default client.
func TestGrade_RevocationWithoutClient(t *testing.T) {
	t.Parallel()
	e := newEngine(t)
	o := opts()
	o.Revocation = &certs.RevocationConfig{}
	it, res := e.GradeCert(context.Background(), "x", bundle(t, "mldsa87.pem"), rules.CNSA2, o)
	assert.Nil(t, res)
	assert.Contains(t, it.Error, "need an HTTP client")
	scan := &tlsprobe.Result{Target: "h", Chain: bundle(t, "mldsa87.pem").DER,
		Chains: []tlsprobe.CollectedChain{{Kind: tlsprobe.ChainAny, Chain: bundle(t, "mldsa87.pem").DER}}}
	it, res = e.GradeTLS(context.Background(), "h:443", scan, rules.CNSA2, o)
	assert.Nil(t, res)
	assert.Contains(t, it.Error, "need an HTTP client")
}
