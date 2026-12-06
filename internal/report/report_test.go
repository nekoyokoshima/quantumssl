package report_test

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
	"github.com/nekoyokoshima/quantumssl/internal/version"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// endpointReport builds a report with an endpoint result so every renderer branch runs:
// baseline, caps, inspection, hostname, revocation, unused certificates and an error item.
func endpointReport(t *testing.T) *report.Report {
	t.Helper()
	r := rules.MustLoad()
	e, err := rating.Default()
	require.NoError(t, err)
	fx := filepath.Join("..", "certs", "testdata", "certs")
	roots, err := os.ReadFile(filepath.Join(fx, "roots.pem"))
	require.NoError(t, err)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "test roots", PEM: roots}}})
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(fx, "p384.pem"))
	require.NoError(t, err)
	extra, err := os.ReadFile(filepath.Join(fx, "ed25519.pem"))
	require.NoError(t, err)
	b, err := certs.ParseBytes("p384.pem", append(data, extra...), certs.ParseOptions{MaxBytes: certs.CLIMaxBytes})
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: ts, Hostname: "wrong.example", Now: func() time.Time { return testNow }})
	require.NoError(t, err)
	a.Revocation = certs.Revocation{Checked: true, Revoked: algo.No, Method: "OCSP http://ocsp.test", Detail: "good"}
	ep := rating.Endpoint{
		Protocols:    []string{algo.TLS12, algo.TLS13},
		KeyExchanges: []algo.KeyExchange{{Kind: algo.KexGroup, Group: "X25519MLKEM768"}, {Kind: algo.KexGroup, Group: "x25519"}},
		Ciphers:      []string{"AES-256-GCM", "AES-128-GCM"},
		EarlyData:    algo.Unknown,
		Cert:         a.Evidence(),
	}
	res, err := e.RateEndpoint(ep, rating.CNSA2)
	require.NoError(t, err)
	return &report.Report{
		Tool: "QuantumSSL", Build: version.Info{Version: "test"}, Generated: testNow, Profile: rating.CNSA2,
		RulesVersion: r.Version, RatingVersion: e.Config().Version, Disclaimer: report.Disclaimer,
		Items: []report.Item{report.CertItem(filepath.Join("dir", "p384.pem"), a, res), report.ErrorItem("bad.pem", errors.New("no certificate found"))},
	}
}

func TestWrite_Text(t *testing.T) {
	t.Parallel()
	rep := endpointReport(t)
	var buf bytes.Buffer
	require.NoError(t, report.Write(&buf, "text", rep, report.Options{}))
	out := buf.String()
	for _, want := range []string{
		"[endpoint grade]", "Baseline (SSL Labs 2009r tables, no Changes rules)",
		"Hostname: wrong.example does NOT match the certificate", "Revocation: revoked no; OCSP",
		"Inspection CI-MISMATCH -> M", "Cap R7 (cap at A-)", "unused", "Error: no certificate found",
		"Advisory checklist (PP-26-4956)", "Mitigation plan", "Proposed path:", report.Disclaimer,
	} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, "\x1b[", "no colour unless asked")

	buf.Reset()
	require.NoError(t, report.Write(&buf, "text", rep, report.Options{Color: true}))
	assert.Contains(t, buf.String(), "\x1b[31mM\x1b[0m", "grade letter coloured but still shown")
}

func TestWrite_JSON(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	require.NoError(t, report.Write(&buf, "json", endpointReport(t), report.Options{}))
	out := buf.String()
	assert.Contains(t, out, `"source": "dir/p384.pem"`, "a path has / on every system")
	assert.Contains(t, out, `"kind": "endpoint"`)
	assert.Contains(t, out, `"baseline"`)
	assert.Contains(t, out, `"error": "no certificate found"`)
}

// A backslash in a file name (possible everywhere but on Windows, where it separates folders) stays
// and is escaped.
func TestWrite_JSONBackslash(t *testing.T) {
	t.Parallel()
	want := `"source": "dir\\p384.pem"`
	if runtime.GOOS == "windows" {
		want = `"source": "dir/p384.pem"`
	}
	rep := endpointReport(t)
	rep.Items = []report.Item{report.ErrorItem(`dir\p384.pem`, errors.New("x"))}
	var buf bytes.Buffer
	require.NoError(t, report.Write(&buf, "json", rep, report.Options{}))
	assert.Contains(t, buf.String(), want)
}

func TestWrite_Markdown(t *testing.T) {
	t.Parallel()
	rep := endpointReport(t)
	rep.Items[0].InputNotes = append(rep.Items[0].InputNotes, "a | b <script>*x*</script>")
	var buf bytes.Buffer
	require.NoError(t, report.Write(&buf, "md", rep, report.Options{}))
	out := buf.String()
	assert.Contains(t, out, "# QuantumSSL report")
	assert.Contains(t, out, "| CI-MISMATCH | Inspection: M |")
	// A note that quotes no certificate or server value is our own text, escaped (G43 review).
	assert.Contains(t, out, `Note: a \| b &lt;script&gt;\*x\*&lt;/script&gt;`)
	checkMarkdownSafe(t, out)
	assert.Contains(t, out, "Error: no certificate found")
	assert.Contains(t, out, "Trust: Trusted. Anchor: `CN=QuantumSSL test root p384,O=QuantumSSL test fixtures` (test roots).",
		"only the quoted subject is a code span")
}

func TestWrite_UnknownFormat(t *testing.T) {
	t.Parallel()
	require.Error(t, report.Write(&bytes.Buffer{}, "xml", endpointReport(t), report.Options{}))
}

func TestGradeLine(t *testing.T) {
	t.Parallel()
	rep := endpointReport(t)
	line := report.GradeLine(rep.Items[0].Result)
	assert.True(t, strings.HasPrefix(line, "M (score "))
	assert.Contains(t, line, "R7")
}

var update = flag.Bool("update", false, "rewrite golden files")

// tlsReport is a report with a fully populated TLS scan and a "not collected" item (D-068).
func tlsReport(t *testing.T) *report.Report {
	t.Helper()
	rep := endpointReport(t)
	scan := &tlsprobe.Result{
		Target: "mail.example.test:25", Address: "192.0.2.10:25", SNI: "mail.example.test", StartTLS: "smtp",
		Protocols:       []tlsprobe.Protocol{{ID: "ssl2", Supported: true}, {ID: "tls1.2", Supported: true}, {ID: "tls1.3", Supported: true}},
		Groups:          []tlsprobe.Group{{Code: 0x11EC, Name: "X25519MLKEM768", Via: "hrr", Recognised: true}, {Code: 0x1D, Name: "x25519", Via: "hrr", Recognised: true}},
		GroupPreference: &tlsprobe.GroupPreference{Selected: "X25519MLKEM768", Order: "server"},
		Suites: []tlsprobe.ProtocolSuites{
			{Protocol: "tls1.3", Suites: []tlsprobe.SuiteInfo{{Code: 0x1302, Name: "TLS_AES_256_GCM_SHA384", Kex: "tls13", Cipher: "AES-256-GCM"}}},
			{Protocol: "tls1.2", Suites: []tlsprobe.SuiteInfo{{Code: 0x0035, Name: "TLS_RSA_WITH_AES_256_CBC_SHA", Kex: "rsa", Cipher: "AES-256-CBC"}}},
		},
		Curves:              []tlsprobe.Group{{Code: 0x17, Name: "secp256r1", Recognised: true}, {Code: 0x13, Name: "secp192r1"}},
		DH:                  []tlsprobe.DHParams{{Bits: 2048, Name: "rfc5114-2048-256", Kind: "dhe_fixed_subgroup", IKEGroup: 24}, {Bits: 3072, Name: "ffdhe3072", Kind: "group"}},
		RSAKeyTransportBits: 2048, StaticECDHCurve: "secp384r1", SSLv2Ciphers: []string{"RC4"},
		Extras:    tlsprobe.Extras{SecureRenegotiation: "yes", FallbackSCSV: "no", Compression: "no"},
		EarlyData: algo.No, EarlyDataNote: "2 session ticket(s) received, none allowing early data.",
		ChainSource: "TLS 1.3 handshake (X25519MLKEM768)", Connections: 87, Notes: []string{"a probe note"},
	}
	rep.Items[0].TLS = scan
	// D-070 / D-085: the graded chain's client view and the other chains (one the same, one
	// different, with its own trust and findings: a P-256 intermediate under a private anchor).
	rep.Items[0].ChainKind = "browser"
	rep.AssessedAsOf, rep.AsOfOverride = time.Date(2027, 3, 16, 0, 0, 0, 0, time.UTC), true
	{
		r := rules.MustLoad()
		e, err := rating.Default()
		require.NoError(t, err)
		fx := filepath.Join("..", "certs", "testdata", "certs")
		roots, err := os.ReadFile(filepath.Join(fx, "roots.pem"))
		require.NoError(t, err)
		ts, err := certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "test roots", PEM: roots}}})
		require.NoError(t, err)
		data, err := os.ReadFile(filepath.Join(fx, "p256-intermediate.pem"))
		require.NoError(t, err)
		b, err := certs.ParseBytes("p256-intermediate.pem", data, certs.ParseOptions{MaxBytes: certs.CLIMaxBytes})
		require.NoError(t, err)
		a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: ts, Now: func() time.Time { return rep.AssessedAsOf }})
		require.NoError(t, err)
		res, err := e.RateCertificate(a.Evidence(), rating.CNSA2)
		require.NoError(t, err)
		rep.Items[0].AlsoServed = []report.ServedChain{
			report.ServedSame("ml-dsa", "TLS 1.3 handshake (X25519MLKEM768, ML-DSA signature_algorithms)", "browser"),
			report.Served("classical", "TLS 1.3 handshake (X25519MLKEM768, Chrome classical signature_algorithms)", a, res),
		}
	}
	bare := &tlsprobe.Result{Target: "x.test:443", Address: "192.0.2.11:443", Protocols: []tlsprobe.Protocol{{ID: "tls1.3", Supported: true}},
		Extras: tlsprobe.Extras{SecureRenegotiation: "n/a", FallbackSCSV: "n/a", Compression: "n/a"}, EarlyData: algo.Unknown}
	rep.Items = append(rep.Items, report.TLSNotCollectedItem("x.test:443", bare))
	return rep
}

func TestWrite_TLSGolden(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"text", "md"} {
		var buf bytes.Buffer
		require.NoError(t, report.Write(&buf, format, tlsReport(t), report.Options{}))
		out := buf.String()
		assert.Contains(t, out, "the real SSL Labs grade may be lower")
		assert.Contains(t, out, report.NotCollected)
		assert.Contains(t, out, "Assessed as of 2027-03-16T00:00:00Z (--as-of)")
		assert.Contains(t, out, "ECDSA P-256 CA key")
		path := filepath.Join("testdata", "golden", "tls_report."+format+".golden")
		if *update {
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
			require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
		}
		want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
		require.NoError(t, err, "run go test ./internal/report -update")
		assert.Equal(t, string(want), out)
	}
	// TLSItem keeps the certificate view and adds the scan.
	src := tlsReport(t).Items[0]
	it := report.TLSItem("h:443", src.TLS, &certs.Assessment{}, src.Result)
	assert.Equal(t, src.TLS, it.TLS)
}
