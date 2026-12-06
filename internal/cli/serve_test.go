package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

const serveTestToken = "serve-test-admin-token-0123456789abcdef" // #nosec G101 -- test value

// serve starts the portal, answers on the listener the test opened, and stops cleanly when its
// context ends (SIGINT/SIGTERM in main), with the effective configuration logged and audited
// without secrets.
func TestServe(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var stderr bytes.Buffer
	a := &App{Stdout: io.Discard, Stderr: &stderr, IsTerminal: func() bool { return false },
		Environ: func() []string {
			return []string{"QUANTUMSSL_ADMIN_TOKEN=" + serveTestToken, "QUANTUMSSL_ALLOWED_TARGETS=example.com", "HOME=/x"}
		},
		Listen: func(addr string) (net.Listener, error) {
			assert.Equal(t, "127.0.0.1:9", addr, "the --listen flag")
			return ln, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	code := make(chan int, 1)
	go func() { code <- a.Run(ctx, []string{"serve", "--listen", "127.0.0.1:9", "--data", dir}) }()

	base := "http://" + ln.Addr().String()
	for _, p := range []string{"/healthz", "/readyz", "/login"} {
		resp, err := http.Get(base + p) // #nosec G107 -- the test's own loopback listener
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode, p)
	}
	cancel()
	require.Equal(t, ExitOK, <-code)
	logs := stderr.String()
	assert.Contains(t, logs, `"msg":"listening"`)
	assert.Contains(t, logs, `"msg":"stopped"`)
	assert.Contains(t, logs, `"admin_token":"set"`)
	assert.Contains(t, logs, "TLS-terminating proxy", "the A4 startup warning")
	assert.NotContains(t, logs, serveTestToken)

	db, err := store.Open(context.Background(), dir, store.Options{})
	require.NoError(t, err)
	defer db.Close()
	es, err := db.AuditPage(context.Background(), 0, 10)
	require.NoError(t, err)
	require.NotEmpty(t, es)
	assert.Equal(t, "server.start", es[len(es)-1].Action)
	assert.Contains(t, es[len(es)-1].Detail, "admin_token=set")
	assert.NotContains(t, es[len(es)-1].Detail, serveTestToken)
}

func TestServe_ConfigErrors(t *testing.T) {
	t.Parallel()
	var stderr bytes.Buffer
	a := &App{Stdout: io.Discard, Stderr: &stderr, IsTerminal: func() bool { return false },
		Environ: func() []string {
			return []string{"QUANTUMSSL_MODE=public", "QUANTUMSSL_AUTH_MODE=none", "QUANTUMSSL_ALLOWED_TARGET=x"}
		}}
	assert.Equal(t, ExitInvalidInput, a.Run(context.Background(), []string{"serve", "--data", t.TempDir()}))
	out := stderr.String()
	assert.Contains(t, out, "not allowed in public mode")
	assert.Contains(t, out, "QUANTUMSSL_ALLOWED_TARGET is ignored", "warnings are logged even when the configuration is refused")
	assert.Equal(t, ExitInvalidInput, (&App{Stdout: io.Discard, Stderr: io.Discard}).Run(context.Background(), []string{"serve"}),
		"no environment")
	assert.Equal(t, ExitInvalidInput, a.Run(context.Background(), []string{"serve", "extra"}), "no arguments")
}
