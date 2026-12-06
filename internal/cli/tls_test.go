package cli_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/cli"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// goTLSServer is an in-process crypto/tls server reached through net.Pipe (no network). Raw
// probes get Go's real answers: HelloRetryRequests, alerts and TLS 1.2 flights.
type goTLSServer struct {
	cfg  *tls.Config
	root []byte // PEM
	wg   sync.WaitGroup
	fail bool
}

func newGoTLSServer(t *testing.T) *goTLSServer {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rootT := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cli test root"},
		NotBefore: testNow.Add(-48 * time.Hour), NotAfter: testNow.AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootT, rootT, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	leafT := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "cli test leaf"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.AddDate(0, 3, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer: []string{"http://ocsp.test.invalid/"}, SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafT, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	return &goTLSServer{
		cfg: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
			MinVersion:   tls.VersionTLS12,
		},
		root: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}),
	}
}

func (s *goTLSServer) DialContext(context.Context, string, string) (net.Conn, error) {
	if s.fail {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer server.Close()
		_ = server.SetDeadline(time.Now().Add(10 * time.Second))
		tc := tls.Server(server, s.cfg)
		if tc.Handshake() == nil {
			buf := make([]byte, 64)
			_, _ = tc.Read(buf)
		}
	}()
	return client, nil
}

func runTLS(t *testing.T, srv *goTLSServer, stdin string, stdinTTY bool, args ...string) run {
	t.Helper()
	var out, errb bytes.Buffer
	app := &cli.App{
		Stdout: &out, Stderr: &errb,
		Getenv:          func(string) string { return "" },
		Now:             func() time.Time { return testNow },
		IsTerminal:      func() bool { return false },
		Stdin:           strings.NewReader(stdin),
		StdinIsTerminal: func() bool { return stdinTTY },
		ProbeOptions: func(o *tlsprobe.Options) {
			o.Rate = -1
			o.TicketWindow = 300 * time.Millisecond
			o.Now = time.Now // deadlines need the real clock; certificate checks use testNow
			if srv != nil {
				o.Dialer = srv
			}
		},
	}
	code := app.Run(context.Background(), append([]string{"tls"}, args...))
	if srv != nil {
		srv.wg.Wait()
	}
	return run{code, out.String(), errb.String()}
}

func rootFile(t *testing.T, srv *goTLSServer) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(p, srv.root, 0o600))
	return p
}

// TestTLS_GradesGoServer scans a crypto/tls server end to end and grades it. Go's defaults:
// TLS 1.2 + 1.3, hybrid PQC groups next to classical ones (R7), AES-128 and ChaCha20 next to
// AES-256, a P-384 leaf signed with SHA-384 under a P-384 root. cnsa2 by hand: protocol
// (100+80)/2 = 90, key exchange (SecP384r1MLKEM1024 90 + x25519 40)/2 = 65, authentication 60,
// cipher (100+60)/2 = 80: 22.5 + 19.5 + 12 + 20 = 74, B. R7 (cap A-) does not lower it.
func TestTLS_GradesGoServer(t *testing.T) {
	t.Parallel()
	srv := newGoTLSServer(t)
	r := runTLS(t, srv, "", false, "--i-am-authorized", "--yes", "--ca-bundle", rootFile(t, srv), "--format", "json", "127.0.0.1")
	require.Equal(t, cli.ExitOK, r.code, r.stderr)
	require.Contains(t, r.stderr, "quantumssl will connect to:\n  127.0.0.1:443")
	rep := decode(t, r.stdout)
	require.Len(t, rep.Items, 1)
	it := rep.Items[0]
	require.Empty(t, it.Error)
	require.NotNil(t, it.TLS)
	require.Equal(t, "trusted", string(it.Trust.Status))
	require.Equal(t, "B", it.Result.Grade)
	require.Equal(t, "74", it.Result.Score.String())
	require.Equal(t, []string{"R7"}, it.Result.CapIDs())
	assert.Equal(t, "TLS 1.3 handshake (X25519MLKEM768, Chrome signature_algorithms)", it.TLS.ChainSource, "the group Go prefers")
	assert.True(t, it.TLS.Supported("tls1.2"))
	assert.Equal(t, "server", it.TLS.GroupPreference.Order)
	assert.NotNil(t, it.Result.Baseline)
	assert.NotEmpty(t, it.Result.Baseline.Caveat)

	// Text and Markdown show the TLS section and the baseline caveat (D-075).
	for _, format := range []string{"text", "md"} {
		r = runTLS(t, srv, "", false, "--i-am-authorized", "--yes", "--ca-bundle", rootFile(t, srv), "--format", format, "--profile", "nist", "127.0.0.1:443")
		require.Equal(t, cli.ExitOK, r.code, r.stderr)
		assert.Contains(t, r.stdout, "TLS scan")
		assert.Contains(t, r.stdout, "the real SSL Labs grade may be lower")
		assert.Contains(t, r.stdout, "TLS 1.3 groups accepted:")
	}

	// --fail-on and the SNI/hostname flags.
	r = runTLS(t, srv, "", false, "--i-am-authorized", "--yes", "--fail-on", "grade:A", "--sni", "localhost", "--hostname", "localhost", "--format", "json", "127.0.0.1")
	assert.Equal(t, cli.ExitFailOn, r.code, "untrusted without --ca-bundle: T is worse than A")
}

func TestTLS_ScanErrors(t *testing.T) {
	t.Parallel()
	srv := newGoTLSServer(t)
	srv.fail = true
	r := runTLS(t, srv, "", false, "--i-am-authorized", "--yes", "--format", "json", "127.0.0.1:8443")
	assert.Equal(t, cli.ExitScanError, r.code)
	assert.Contains(t, decode(t, r.stdout).Items[0].Error, "connection refused")

	// A TLS 1.2 server whose chain was not sent: no letter grade, exit 2 (D-068).
	srv = newGoTLSServer(t)
	srv.cfg.MaxVersion = tls.VersionTLS12
	srv.cfg.Certificates = nil
	srv.cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("no cert") }
	r = runTLS(t, srv, "", false, "--i-am-authorized", "--yes", "--format", "text", "127.0.0.1")
	assert.Equal(t, cli.ExitScanError, r.code)
	assert.Contains(t, r.stdout, "certificate chain not collected")
}

func TestTLS_Authorization(t *testing.T) {
	t.Parallel()
	srv := newGoTLSServer(t)
	r := runTLS(t, srv, "", true, "127.0.0.1")
	assert.Equal(t, cli.ExitInvalidInput, r.code)
	assert.Contains(t, r.stderr, "--i-am-authorized")

	r = runTLS(t, srv, "", false, "--i-am-authorized", "127.0.0.1")
	assert.Equal(t, cli.ExitInvalidInput, r.code)
	assert.Contains(t, r.stderr, "pass --yes")

	r = runTLS(t, srv, "n\n", true, "--i-am-authorized", "127.0.0.1")
	assert.Equal(t, cli.ExitInvalidInput, r.code)
	assert.Contains(t, r.stderr, "scan cancelled")

	r = runTLS(t, srv, "yes\n", true, "--i-am-authorized", "--ca-bundle", rootFile(t, srv), "--format", "json", "127.0.0.1")
	assert.Equal(t, cli.ExitOK, r.code, r.stderr)
	assert.Contains(t, r.stderr, "Proceed? [y/N]")
}

func TestTLS_InvalidInput(t *testing.T) {
	t.Parallel()
	many := make([]string, 101)
	for i := range many {
		many[i] = "127.0.0.1"
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"sni", []string{"--sni", "bad name!", "x.test"}, "--sni"},
		{"sni ip", []string{"--sni", "192.0.2.1", "x.test"}, "--sni"},
		{"hostname", []string{"--hostname", "bad_/", "x.test"}, "--hostname"},
		{"starttls", []string{"--starttls", "gopher", "x.test"}, "--starttls"},
		{"concurrency", []string{"--concurrency", "9", "x.test"}, "--concurrency"},
		{"timeout", []string{"--timeout", "10ms", "x.test"}, "--timeout"},
		{"rate", []string{"--rate", "100", "x.test"}, "--rate"},
		{"target", []string{"bad host!"}, "invalid host name"},
		{"port", []string{"x.test:99999"}, "invalid port"},
		{"port text", []string{"x.test:https"}, "invalid port"},
		{"empty", []string{""}, "empty"},
		{"profile", []string{"--profile", "cnsa9", "x.test"}, "unknown profile"},
		{"ca bundle", []string{"--ca-bundle", "/no/such/file.pem", "--yes", "x.test"}, "--ca-bundle"},
		{"too many", many, "at most 100"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := runTLS(t, nil, "", false, append([]string{"--i-am-authorized"}, tc.args...)...)
			assert.Equal(t, cli.ExitInvalidInput, r.code)
			assert.Contains(t, r.stderr, tc.want)
		})
	}
}

// TestTLS_Targets checks target parsing through the confirmation list.
func TestTLS_Targets(t *testing.T) {
	t.Parallel()
	r := runTLS(t, nil, "n\n", true, "--i-am-authorized", "--starttls", "smtp", "Mail.Example.TEST.", "[2001:db8::1]:587", "2001:db8::2", "192.0.2.1:8443")
	assert.Equal(t, cli.ExitInvalidInput, r.code)
	for _, want := range []string{"mail.example.test:25", "[2001:db8::1]:587", "[2001:db8::2]:25", "192.0.2.1:8443"} {
		assert.Contains(t, r.stderr, want)
	}
}
