package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cloudflareRanges are Cloudflare's published ranges as test input (SPEC §12.1; the deployment
// refreshes the real list from cloudflare.com/ips in Phase 4). The widest are IPv4 /13 and IPv6
// /29, inside the trusted-proxy width limits (/12, /28; D-093).
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

// SPEC §12.1: visitor → Cloudflare → Nginx Proxy Manager (Docker network) → portal (D-101): NPM, the
// direct peer, appends the Cloudflare edge; the visitor is the one entry left of it. Entries the client wrote are never used, and a request that bypasses Cloudflare
// yields the sender's own address.
func TestProxyChain_CloudflareAndNPM(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_TRUSTED_PROXIES", "172.18.0.0/16",
		"QUANTUMSSL_TRUSTED_EDGE", strings.Join(cloudflareRanges, ","), "QUANTUMSSL_ADMIN_CIDRS", "203.0.113.0/24")
	require.Len(t, ts.s.cfg.TrustedEdge, len(cloudflareRanges), "every range is accepted")

	npm := "172.18.0.5:41000"
	cases := []struct {
		name, xff, want string
	}{
		{"visitor via Cloudflare", "198.51.100.23, 104.16.5.6", "198.51.100.23"},
		{"IPv6 visitor via a Cloudflare IPv6 edge", "2001:db8:aa::1, 2a06:98c0::7", "2001:db8:aa::1"},
		{"client-written entries on the left are ignored", "203.0.113.9, 198.51.100.23, 172.64.1.1", "198.51.100.23"},
		{"bypassing Cloudflare: NPM appends the sender itself", "203.0.113.9, 192.0.2.66", "192.0.2.66"},
	}
	for _, c := range cases {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = npm
		r.Header.Set("X-Forwarded-For", c.xff)
		assert.Equal(t, c.want, ts.s.clientIP(r).String(), c.name)
	}
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = npm
	r.Header.Set("X-Real-IP", "203.0.113.9")
	assert.Equal(t, "172.18.0.5", ts.s.clientIP(r).String(), "X-Real-IP is ignored")

	// HTTPS from NPM: HSTS and __Host- cookies.
	resp := ts.do(req{path: "/", remote: npm, headers: map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "198.51.100.23, 104.16.5.6"}})
	assert.Equal(t, "max-age=31536000", resp.Header.Get("Strict-Transport-Security"))
	assert.NotNil(t, cookieNamed(resp, "__Host-quantumssl_csrf"))

	// The admin gate uses the same client address: a forged left-most entry does not open it.
	forged := req{path: "/admin", remote: npm, headers: map[string]string{"X-Forwarded-For": "203.0.113.9, 198.51.100.23, 104.16.5.6"}}
	assert.Equal(t, http.StatusNotFound, ts.do(forged).StatusCode)
	inside := req{path: "/admin", remote: npm, headers: map[string]string{"X-Forwarded-For": "203.0.113.9, 104.16.5.6"}}
	assert.Equal(t, http.StatusSeeOther, ts.do(inside).StatusCode, "the real visitor inside ADMIN_CIDRS reaches the login redirect")
}
