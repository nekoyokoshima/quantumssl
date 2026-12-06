package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The compiled program, run as a user runs it. The other tests call the code; this one starts
// quantumssl (quantumssl.exe) itself, on this system.
//
// With RELEASE_FILES (a folder with the files of a release) and RELEASE_TAG it tests the program out
// of the released archive for this system instead of compiling one. The release workflow does that on
// Windows before anything is published.

// program returns the path of the program to test, and the version it must report.
func program(t *testing.T) (path, version string) {
	t.Helper()
	name := "quantumssl"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path = filepath.Join(t.TempDir(), name)
	dir, tag := os.Getenv("RELEASE_FILES"), os.Getenv("RELEASE_TAG")
	if dir == "" {
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w -X github.com/nekoyokoshima/quantumssl/internal/version.Version=1.2.3-test", "-o", path, ".")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return path, "1.2.3-test"
	}
	version, ok := strings.CutPrefix(tag, "v")
	require.True(t, ok, "RELEASE_TAG %q", tag)
	archive := filepath.Join(dir, fmt.Sprintf("quantumssl_%s_%s_%s", version, runtime.GOOS, runtime.GOARCH))
	var src io.Reader
	if runtime.GOOS == "windows" {
		z, err := zip.OpenReader(archive + ".zip")
		require.NoError(t, err)
		defer z.Close()
		f, err := z.Open(name)
		require.NoError(t, err)
		defer f.Close()
		src = f
	} else {
		f, err := os.Open(archive + ".tar.gz")
		require.NoError(t, err)
		defer f.Close()
		gz, err := gzip.NewReader(f)
		require.NoError(t, err)
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			require.NoError(t, err, "no %s in the archive", name)
			if h.Name == name {
				break
			}
		}
		src = tr
	}
	out, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o700) // #nosec G302 -- a program
	require.NoError(t, err)
	_, err = io.Copy(out, src) // #nosec G110 -- our own release
	require.NoError(t, err)
	require.NoError(t, out.Close())
	t.Logf("testing the program of %s", filepath.Base(archive))
	return path, version
}

type gradedItem struct {
	Source string `json:"source"`
	Error  string `json:"error"`
	Result *struct {
		Grade          string      `json:"grade"`
		IfTrustedGrade string      `json:"if_trusted_grade"`
		Score          json.Number `json:"score"`
		Caps           []struct {
			ID string `json:"id"`
		} `json:"caps"`
	} `json:"result"`
	Trust *struct {
		Status string `json:"status"`
	} `json:"trust"`
}

func TestProgram(t *testing.T) {
	exe, version := program(t)
	run := func(t *testing.T, args ...string) (string, string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if _, ok := err.(*exec.ExitError); err != nil && !ok {
			t.Fatalf("%v: %v", args, err)
		}
		return stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()
	}
	grades := func(t *testing.T, out string) []gradedItem {
		t.Helper()
		var g struct {
			Items []gradedItem `json:"items"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &g), "%s", out)
		return g.Items
	}
	fixtures := filepath.Join("..", "..", "internal", "certs", "testdata", "certs")
	roots := filepath.Join(fixtures, "roots.pem")

	t.Run("version", func(t *testing.T) {
		out, _, code := run(t, "version")
		assert.Equal(t, 0, code)
		assert.True(t, strings.HasPrefix(out, "QuantumSSL "+version+" (commit "), "%s", out)
	})

	// Every fixture in both profiles, against the same reference file as the in-process test.
	t.Run("grades", func(t *testing.T) {
		entries, err := os.ReadDir(fixtures)
		require.NoError(t, err)
		var files []string
		for _, e := range entries {
			if e.Name() != "roots.pem" {
				files = append(files, filepath.Join(fixtures, e.Name()))
			}
		}
		sort.Strings(files)
		var got strings.Builder
		for _, profile := range []string{"cnsa2", "nist"} {
			out, stderr, code := run(t, append([]string{"cert", "--profile", profile, "--format", "json", "--as-of", "2026-12-04T12:00:00Z", "--ca-bundle", roots}, files...)...)
			require.Equal(t, 0, code, stderr)
			for _, it := range grades(t, out) {
				require.Empty(t, it.Error, it.Source)
				caps := []string{}
				for _, c := range it.Result.Caps {
					caps = append(caps, c.ID)
				}
				fmt.Fprintf(&got, "%-6s %-24s grade %-2s if-trusted %-2s score %-4s trust %-14s caps %v\n",
					profile, filepath.Base(it.Source), it.Result.Grade, it.Result.IfTrustedGrade, it.Result.Score, it.Trust.Status, caps)
			}
		}
		want, err := os.ReadFile(filepath.Join("..", "..", "internal", "cli", "testdata", "golden", "cert_grades.golden"))
		require.NoError(t, err)
		assert.Equal(t, string(want), got.String())
	})

	t.Run("reports", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "with a space")
		_, stderr, code := run(t, "cert", "--ca-bundle", roots, "--out", dir, filepath.Join(fixtures, "mldsa87.pem"))
		require.Equal(t, 0, code, stderr)
		for name, start := range map[string]string{"report.json": "{", "report.md": "# QuantumSSL report", "report.txt": "QuantumSSL ", "report.html": "<!DOCTYPE html>", "report.pdf": "%PDF-"} {
			b, err := os.ReadFile(filepath.Join(dir, name))
			require.NoError(t, err)
			assert.True(t, bytes.HasPrefix(b, []byte(start)), name)
			assert.NotContains(t, string(b[:min(len(b), 200)]), "\r\n", name)
		}
	})

	t.Run("errors", func(t *testing.T) {
		_, stderr, code := run(t, "cert", filepath.Join(fixtures, "nope.pem"))
		assert.Equal(t, 3, code)
		assert.Contains(t, stderr, "nope.pem")
		_, stderr, code = run(t, "tls", "127.0.0.1:1")
		assert.Equal(t, 3, code)
		assert.Contains(t, stderr, "--i-am-authorized")
		_, _, code = run(t, "cert", "--format", "json", "--fail-on", "weak", "--ca-bundle", roots, filepath.Join(fixtures, "rsa2048.pem"))
		assert.Equal(t, 1, code)
	})

	// A live scan over the network stack of this system, of a TLS 1.3 server in this test.
	t.Run("live scan", func(t *testing.T) {
		addr := tlsServer(t)
		out, stderr, code := run(t, "tls", "--i-am-authorized", "--yes", "--format", "json", "--rate", "50", "--concurrency", "8", addr)
		require.Equal(t, 0, code, stderr)
		items := grades(t, out)
		require.Len(t, items, 1)
		require.Empty(t, items[0].Error)
		assert.Equal(t, "T", items[0].Result.Grade, "a self-signed certificate")
		// 75 is a B: Go's server also accepts AES-128 and ChaCha20 in TLS 1.3, whatever its settings.
		assert.Equal(t, "B", items[0].Result.IfTrustedGrade)
		assert.Equal(t, "75", items[0].Result.Score.String())
		var caps []string
		for _, c := range items[0].Result.Caps {
			caps = append(caps, c.ID)
		}
		assert.Equal(t, []string{"R7", "R8", "R13"}, caps, "classical groups too, no CNSA 2.0 group, no revocation information")
		for _, want := range []string{"X25519MLKEM768", "TLS_AES_256_GCM_SHA384", "TLS 1.3"} {
			assert.Contains(t, out, want)
		}
	})

	// The portal and the health check of the image, as two processes.
	t.Run("portal", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())
		env := append(os.Environ(), "QUANTUMSSL_AUTH_MODE=none", "QUANTUMSSL_LISTEN="+addr, "QUANTUMSSL_DATA_DIR="+t.TempDir(), "QUANTUMSSL_ALLOWED_TARGETS=example.com")
		ctx, cancel := context.WithCancel(context.Background())
		serve := exec.CommandContext(ctx, exe, "serve")
		var logs bytes.Buffer
		serve.Env, serve.Stderr = env, &logs
		require.NoError(t, serve.Start())
		stop := func() { cancel(); _ = serve.Wait() } // before the data folder is removed
		defer stop()
		healthy := func() bool {
			cmd := exec.Command(exe, "healthcheck")
			cmd.Env = env
			return cmd.Run() == nil
		}
		if !assert.Eventually(t, healthy, 30*time.Second, 200*time.Millisecond) {
			stop()
			t.Fatalf("the portal did not become healthy:\n%s", logs.String())
		}
		resp, err := http.Get("http://" + addr + "/") // #nosec G107 -- our own loopback server
		require.NoError(t, err)
		defer resp.Body.Close()
		page, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Contains(t, string(page), "QuantumSSL")
	})
}

// tlsServer is a TLS 1.3 server on loopback with hybrid post-quantum and classical key exchange.
func tlsServer(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "program.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: x509.ECDSAWithSHA384}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}
