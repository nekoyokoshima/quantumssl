package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHealthAddr(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ listen, want string }{
		{"", "127.0.0.1:8080"},
		{":9000", "127.0.0.1:9000"},
		{"0.0.0.0:8080", "127.0.0.1:8080"},
		{"[::]:8080", "127.0.0.1:8080"},
		{"localhost:8080", "127.0.0.1:8080"},
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"127.0.0.2:8080", "127.0.0.2:8080"},
		{"[::1]:8080", "[::1]:8080"},
		// Never anything but loopback, and nothing that changes the URL.
		{"192.0.2.1:8080", ""},
		{"example.com:80", ""},
		{":8080@example.com", ""},
		{":8080/x", ""},
		{":http", ""},
		{":0", ""},
		{":70000", ""},
		{"8080", ""},
	} {
		got, err := healthAddr(c.listen)
		assert.Equal(t, c.want, got, c.listen)
		assert.Equal(t, c.want == "", err != nil, c.listen)
	}
}

func TestHealthcheck(t *testing.T) {
	t.Parallel()
	run := func(listen string) (int, string) {
		var stderr bytes.Buffer
		a := &App{Stdout: io.Discard, Stderr: &stderr, IsTerminal: func() bool { return false },
			Environ: func() []string { return []string{"HOME=/x", "QUANTUMSSL_LISTEN=" + listen} }}
		return a.Run(context.Background(), []string{"healthcheck"}), stderr.String()
	}
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") }))
	t.Cleanup(elsewhere.Close)
	for _, c := range []struct {
		name    string
		handler http.HandlerFunc
		code    int
	}{
		{"healthy", func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/healthz", r.URL.Path)
			_, _ = io.WriteString(w, "ok\n")
		}, ExitOK},
		{"error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusInternalServerError) }, ExitFailOn},
		{"another program on the port", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>hello") }, ExitFailOn},
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, elsewhere.URL, http.StatusFound) }, ExitFailOn},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ts := httptest.NewServer(c.handler)
			defer ts.Close()
			code, stderr := run(ts.Listener.Addr().String())
			assert.Equal(t, c.code, code, stderr)
		})
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	free := ln.Addr().String()
	require.NoError(t, ln.Close())
	code, stderr := run(free)
	assert.Equal(t, ExitFailOn, code)
	assert.Contains(t, stderr, "not healthy")
	code, stderr = run("192.0.2.1:8080")
	assert.Equal(t, ExitFailOn, code)
	assert.Contains(t, stderr, "does not listen on loopback")
}
