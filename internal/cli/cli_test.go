package cli_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/nekoyokoshima/quantumssl/internal/cli"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

var fixtures = filepath.Join("..", "certs", "testdata", "certs")

func fx(name string) string { return filepath.Join(fixtures, name) }

type run struct {
	code           int
	stdout, stderr string
}

func runCLI(t *testing.T, env map[string]string, terminal bool, args ...string) run {
	t.Helper()
	var out, errb bytes.Buffer
	app := &cli.App{
		Stdout: &out, Stderr: &errb,
		Getenv:      func(k string) string { return env[k] },
		Now:         func() time.Time { return testNow },
		IsTerminal:  func() bool { return terminal },
		SystemRoots: false,
	}
	code := app.Run(context.Background(), args)
	return run{code, out.String(), errb.String()}
}

func decode(t *testing.T, s string) *report.Report {
	t.Helper()
	var r report.Report
	require.NoError(t, json.Unmarshal([]byte(s), &r), s)
	return &r
}

// gradeOnly decodes just what the summary needs (Score has no UnmarshalJSON).
type gradeOnly struct {
	Items []struct {
		Source string `json:"source"`
		Error  string `json:"error"`
		Trust  *struct {
			Status string `json:"status"`
		} `json:"trust"`
		Result *struct {
			Grade          string          `json:"grade"`
			IfTrustedGrade string          `json:"if_trusted_grade"`
			Score          json.RawMessage `json:"score"`
			Caps           []struct {
				ID string `json:"id"`
			} `json:"caps"`
		} `json:"result"`
	} `json:"items"`
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	got = strings.ReplaceAll(got, runtime.Version(), "GOVERSION") // golden files must not depend on the toolchain
	path := filepath.Join("testdata", "golden", name+".golden")
	if *update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(got), 0o600))
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
	require.NoError(t, err, "run go test ./internal/cli -update to create %s", path)
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Fatalf("golden %s mismatch (-want +got):\n%s", name, diff)
	}
}

// TestCert_AllFixtures is the Phase 1 "done when": `quantumssl cert` grades every fixture.
func TestCert_AllFixtures(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(fixtures)
	require.NoError(t, err)
	var files []string
	for _, e := range entries {
		if e.Name() != "roots.pem" {
			files = append(files, fx(e.Name()))
		}
	}
	sort.Strings(files)
	var lines []string
	for _, profile := range []string{"cnsa2", "nist"} {
		args := append([]string{"cert", "--profile", profile, "--format", "json", "--ca-bundle", fx("roots.pem")}, files...)
		r := runCLI(t, nil, false, args...)
		require.Equal(t, cli.ExitOK, r.code, r.stderr)
		var g gradeOnly
		require.NoError(t, json.Unmarshal([]byte(r.stdout), &g))
		require.Len(t, g.Items, len(files))
		for _, it := range g.Items {
			require.Empty(t, it.Error, it.Source)
			caps := []string{}
			for _, c := range it.Result.Caps {
				caps = append(caps, c.ID)
			}
			lines = append(lines, fmt.Sprintf("%-6s %-24s grade %-2s if-trusted %-2s score %-4s trust %-14s caps %v",
				profile, filepath.Base(it.Source), it.Result.Grade, it.Result.IfTrustedGrade, string(it.Result.Score), it.Trust.Status, caps))
		}
	}
	checkGolden(t, "cert_grades", strings.Join(lines, "\n")+"\n")
}

// TestCert_ReportFormats golden-tests the full text, JSON and Markdown reports.
func TestCert_ReportFormats(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"text", "json", "md"} {
		t.Run("format/"+format, func(t *testing.T) {
			t.Parallel()
			r := runCLI(t, nil, false, "cert", "--format", format, "--ca-bundle", fx("roots.pem"),
				fx("mldsa87.pem"), fx("rsa2048.pem"), fx("mldsa87-leaf-only.pem"), fx("sha1.pem"))
			require.Equal(t, cli.ExitOK, r.code, r.stderr)
			checkGolden(t, "report."+format, r.stdout)
		})
	}
}

func TestCert_ExitCodes(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	notCert := filepath.Join(tmp, "x.pem")
	require.NoError(t, os.WriteFile(notCert, []byte("hello"), 0o600))
	badBundle := filepath.Join(tmp, "bad.pem")
	require.NoError(t, os.WriteFile(badBundle, []byte("nope"), 0o600))
	// What this system says about a missing file ("no such file or directory", or on Windows "The
	// system cannot find the file specified.").
	_, err := os.Open(fx("nope.pem"))
	var missing *os.PathError
	require.ErrorAs(t, err, &missing)
	cases := []struct {
		name string
		args []string
		want int
		err  string
	}{
		{"exit/0 ok", []string{"cert", "--format", "json", fx("mldsa87.pem")}, cli.ExitOK, ""},
		{"exit/3 missing file", []string{"cert", fx("nope.pem")}, cli.ExitInvalidInput, "nope.pem: " + missing.Err.Error()},
		{"exit/3 not a certificate", []string{"cert", "--format", "json", notCert}, cli.ExitInvalidInput, "could not be processed"},
		{"exit/3 bad profile", []string{"cert", "--profile", "fips", fx("mldsa87.pem")}, cli.ExitInvalidInput, "unknown profile"},
		{"exit/3 bad format", []string{"cert", "--format", "xml", fx("mldsa87.pem")}, cli.ExitInvalidInput, "unknown format"},
		{"exit/3 bad fail-on", []string{"cert", "--fail-on", "sometimes", fx("mldsa87.pem")}, cli.ExitInvalidInput, "--fail-on"},
		{"exit/3 bad fail-on grade", []string{"cert", "--fail-on", "grade:Z", fx("mldsa87.pem")}, cli.ExitInvalidInput, "A+ to F"},
		{"exit/3 unknown flag", []string{"cert", "--bogus", fx("mldsa87.pem")}, cli.ExitInvalidInput, "unknown flag"},
		{"exit/3 no args", []string{"cert"}, cli.ExitInvalidInput, "requires at least 1 arg"},
		{"exit/3 missing ca-bundle", []string{"cert", "--ca-bundle", fx("none.pem"), fx("mldsa87.pem")}, cli.ExitInvalidInput, "--ca-bundle"},
		{"exit/3 invalid ca-bundle", []string{"cert", "--ca-bundle", badBundle, fx("mldsa87.pem")}, cli.ExitInvalidInput, "trust anchors"},
		{"exit/3 hostname too long", []string{"cert", "--hostname", strings.Repeat("a", 254), fx("mldsa87.pem")}, cli.ExitInvalidInput, "too long"},
		{"exit/3 empty directory", []string{"cert", tmp + string(os.PathSeparator) + "none"}, cli.ExitInvalidInput, ""},
		{"exit/1 fail-on weak", []string{"cert", "--format", "json", "--fail-on", "weak", "--ca-bundle", fx("roots.pem"), fx("rsa2048.pem")}, cli.ExitFailOn, ""},
		{"exit/0 fail-on weak not triggered", []string{"cert", "--format", "json", "--fail-on", "weak", "--ca-bundle", fx("roots.pem"), fx("mldsa87.pem")}, cli.ExitOK, ""},
		{"exit/1 fail-on interim", []string{"cert", "--format", "json", "--fail-on", "interim", "--ca-bundle", fx("roots.pem"), fx("p384.pem")}, cli.ExitFailOn, ""},
		{"exit/0 fail-on interim, nist ML-DSA-65", []string{"cert", "--profile", "nist", "--format", "json", "--fail-on", "interim", "--ca-bundle", fx("roots.pem"), fx("mldsa65.pem")}, cli.ExitOK, ""},
		{"exit/1 fail-on grade:A", []string{"cert", "--format", "json", "--fail-on", "grade:A", "--ca-bundle", fx("roots.pem"), fx("rsa3072.pem")}, cli.ExitFailOn, ""},
		{"exit/0 fail-on grade:A met by A+", []string{"cert", "--format", "json", "--fail-on", "grade:a", "--ca-bundle", fx("roots.pem"), fx("mldsa87.pem")}, cli.ExitOK, ""},
		{"exit/1 fail-on grade:F on T", []string{"cert", "--format", "json", "--fail-on", "grade:F", fx("selfsigned.pem")}, cli.ExitFailOn, ""},
		{"exit/3 beats exit/1", []string{"cert", "--format", "json", "--fail-on", "weak", "--ca-bundle", fx("roots.pem"), fx("rsa2048.pem"), notCert}, cli.ExitInvalidInput, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := runCLI(t, nil, false, c.args...)
			require.Equal(t, c.want, r.code, "stderr: %s", r.stderr)
			if c.err != "" {
				assert.Contains(t, r.stderr, c.err)
			}
		})
	}
}

func TestCert_Directory(t *testing.T) {
	t.Parallel()
	r := runCLI(t, nil, false, "cert", "--format", "json", "--ca-bundle", fx("roots.pem"), fixtures)
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	rep := decode(t, r.stdout)
	assert.Len(t, rep.Items, 30, "every .pem, .der and .p7b fixture including roots.pem (and the hostile and Unicode sets)")
	for _, it := range rep.Items {
		assert.NotContains(t, it.Source, `\`, "sources use forward slashes on every OS")
	}
}

func TestCert_DefaultFormatAndColor(t *testing.T) {
	t.Parallel()
	r := runCLI(t, nil, false, "cert", fx("mldsa87.pem"))
	assert.True(t, strings.HasPrefix(r.stdout, "{"), "json when piped")

	r = runCLI(t, nil, true, "cert", fx("mldsa87.pem"))
	assert.Contains(t, r.stdout, "QuantumSSL dev: PQC readiness report", "text on a terminal")
	assert.Contains(t, r.stdout, "\x1b[", "colour on a terminal")

	r = runCLI(t, map[string]string{"NO_COLOR": "1"}, true, "cert", fx("mldsa87.pem"))
	assert.NotContains(t, r.stdout, "\x1b[", "NO_COLOR")

	r = runCLI(t, nil, true, "cert", "--no-color", fx("mldsa87.pem"))
	assert.NotContains(t, r.stdout, "\x1b[", "--no-color")
}

func TestCert_OutDir(t *testing.T) {
	t.Parallel()
	out := filepath.Join(t.TempDir(), "reports")
	r := runCLI(t, nil, false, "cert", "--format", "json", "--paper", "letter", "--out", out, fx("p384.pem"))
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	for _, f := range []string{"report.json", "report.md", "report.txt", "report.html", "report.pdf"} {
		b, err := os.ReadFile(filepath.Join(out, f)) // #nosec G304 -- test temp dir
		require.NoError(t, err)
		assert.NotEmpty(t, b)
	}
	h, err := os.ReadFile(filepath.Join(out, "report.html")) // #nosec G304 -- test temp dir
	require.NoError(t, err)
	assert.Contains(t, string(h), "@page{size:letter;", "--paper reaches the HTML report")
	p, err := os.ReadFile(filepath.Join(out, "report.pdf")) // #nosec G304 -- test temp dir
	require.NoError(t, err)
	assert.Contains(t, string(p), "/MediaBox [ 0 0 612.00 792.00 ]", "--paper reaches the PDF report")
	// --out pointing at a file fails as a scan error.
	file := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	r = runCLI(t, nil, false, "cert", "--format", "json", "--out", file, fx("p384.pem"))
	assert.Equal(t, cli.ExitScanError, r.code)
}

// --format html and pdf (G37): PDF to a terminal is refused; a bad --paper is invalid input.
func TestCert_HTMLAndPDF(t *testing.T) {
	t.Parallel()
	r := runCLI(t, nil, false, "cert", "--format", "pdf", "--ca-bundle", fx("roots.pem"), fx("mldsa87.pem"))
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	assert.True(t, strings.HasPrefix(r.stdout, "%PDF-"), "PDF when piped")
	assert.Contains(t, r.stdout, "/MediaBox [ 0 0 595.00 842.00 ]", "A4 by default")
	r = runCLI(t, nil, true, "cert", "--format", "pdf", fx("mldsa87.pem"))
	assert.Equal(t, cli.ExitInvalidInput, r.code)
	assert.Contains(t, r.stderr, "PDF output is binary")
	assert.Empty(t, r.stdout)
	r = runCLI(t, nil, true, "cert", "--format", "html", "--ca-bundle", fx("roots.pem"), fx("mldsa87.pem"))
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	assert.Contains(t, r.stdout, "<!DOCTYPE html>")
	assert.Contains(t, r.stdout, "<dt>Source</dt><dd>CLI</dd>")
	r = runCLI(t, nil, false, "cert", "--paper", "legal", fx("mldsa87.pem"))
	assert.Equal(t, cli.ExitInvalidInput, r.code)
	assert.Contains(t, r.stderr, "--paper")
	r = runCLI(t, nil, false, "cert", "--format", "xml", fx("mldsa87.pem"))
	assert.Contains(t, r.stderr, "want text, json, md, html, pdf")
}

func TestCert_HostnameAndPrivateKey(t *testing.T) {
	t.Parallel()
	r := runCLI(t, nil, false, "cert", "--format", "json", "--ca-bundle", fx("roots.pem"), "--hostname", "other.example", fx("p384.pem"))
	require.Equal(t, cli.ExitOK, r.code)
	assert.Contains(t, r.stdout, `"grade": "M"`)

	tmp := t.TempDir()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	certPEM, err := os.ReadFile(fx("p384.pem"))
	require.NoError(t, err)
	mixed := filepath.Join(tmp, "withkey.pem")
	require.NoError(t, os.WriteFile(mixed, append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...), 0o600))
	r = runCLI(t, nil, false, "cert", "--format", "json", mixed)
	require.Equal(t, cli.ExitOK, r.code)
	assert.Contains(t, r.stdout, "private key was found in the input and ignored")
	assert.NotContains(t, r.stdout, "PRIVATE KEY", "key material is never echoed")
}

func TestCert_PKCS12(t *testing.T) {
	t.Parallel()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "p12.test"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	p12, err := pkcs12.Modern.Encode(k, c, nil, "s3cret")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "id.p12")
	require.NoError(t, os.WriteFile(path, p12, 0o600))

	r := runCLI(t, map[string]string{"QUANTUMSSL_P12_PASSWORD": "s3cret"}, false, "cert", "--format", "json", path)
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	assert.Contains(t, r.stdout, "p12.test")
	assert.NotContains(t, r.stdout, "s3cret", "the password is never printed")

	r = runCLI(t, nil, false, "cert", "--format", "json", path)
	assert.Equal(t, cli.ExitInvalidInput, r.code)
	assert.Contains(t, r.stdout, "not accepted here")
}

func TestVersion(t *testing.T) {
	t.Parallel()
	r := runCLI(t, nil, false, "version")
	require.Equal(t, cli.ExitOK, r.code)
	assert.Contains(t, r.stdout, "QuantumSSL dev")
	e, err := rating.Default()
	require.NoError(t, err)
	assert.Contains(t, r.stdout, "rules "+rules.MustLoad().Version+", rating "+e.Config().Version)
	assert.Equal(t, cli.ExitInvalidInput, runCLI(t, nil, false, "version", "extra").code)
}

func TestNewApp(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	app := cli.NewApp(&out, &out, func() bool { return false })
	assert.True(t, app.SystemRoots)
	assert.NotNil(t, app.Now)
	assert.Equal(t, cli.ExitOK, app.Run(context.Background(), []string{"version"}))
}
