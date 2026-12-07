package server

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
)

// testAdminToken is a test value, not a credential.
const testAdminToken = "test-admin-token-0123456789abcdefghij" // #nosec G101 -- test value

func env(kv ...string) []string {
	out := []string{"PATH=/usr/bin", "HOME=/x"} // non-PQC variables are ignored
	for i := 0; i < len(kv); i += 2 {
		out = append(out, kv[i]+"="+kv[i+1])
	}
	return out
}

func TestLoadConfig_Defaults(t *testing.T) {
	t.Parallel()
	c, warn, err := LoadConfig(env("QUANTUMSSL_ADMIN_TOKEN", testAdminToken), Overrides{})
	require.NoError(t, err)
	assert.Equal(t, ssrf.Internal, c.Mode)
	assert.Equal(t, ":8080", c.Listen)
	assert.Equal(t, "/var/lib/quantumssl", c.DataDir)
	assert.Equal(t, AuthToken, c.AuthMode)
	assert.True(t, c.AdminTokenMatches(testAdminToken))
	assert.False(t, c.AdminTokenMatches(testAdminToken+"x"))
	assert.False(t, c.AdminTokenMatches(""))
	assert.True(t, c.Policy.Disabled(), "empty allowlist: portal scans disabled")
	assert.Equal(t, ssrf.InternalPorts, c.Policy.Ports())
	assert.False(t, c.Policy.CheckRevocation())
	assert.False(t, c.PublicAPI)
	assert.Equal(t, Limits{
		User: Rate{30, time.Hour, 10}, IP: Rate{60, time.Hour, 10}, Login: Rate{10, time.Minute, 10},
		PublicScan: Rate{10, time.Hour, 3}, PublicUpload: Rate{30, time.Hour, 5}, PublicLookup: Rate{60, time.Minute, 20},
		PublicReport: Rate{60, time.Hour, 10},
	}, c.Limits)
	assert.Equal(t, 10*time.Minute, c.TargetInterval)
	assert.Equal(t, time.Hour, c.CacheTTL)
	assert.Equal(t, 30, c.IPRetentionDays)
	assert.Equal(t, 90, c.AuditRetentionDays, "G34")
	assert.Equal(t, 1000000, c.AuditMaxRows, "G34")
	assert.Equal(t, 4, c.MaxConcurrent)
	assert.Equal(t, rules.CNSA2, c.Profile)
	assert.Equal(t, 365, c.RetentionDays)
	assert.Equal(t, "/srv/downloads", c.DownloadsDir)
	joined := strings.Join(warn, "\n")
	assert.Contains(t, joined, "TLS-terminating proxy", "A4 startup warning in token mode")
	assert.Contains(t, joined, "QUANTUMSSL_PUBLIC_HOSTNAME is unset", "D-101: warned when the Host is not checked")
}

func TestLoadConfig_Values(t *testing.T) {
	t.Parallel()
	c, _, err := LoadConfig(env(
		"QUANTUMSSL_MODE", "internal", "QUANTUMSSL_LISTEN", "127.0.0.1:9000", "QUANTUMSSL_DATA_DIR", "/var/lib/pqc",
		"QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "x-auth-user", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16, 192.0.2.1",
		"QUANTUMSSL_PROXY_ADMINS", "alice, bob", "QUANTUMSSL_ADMIN_CIDRS", "10.1.0.0/16,2001:db8::/32",
		"QUANTUMSSL_ALLOWED_TARGETS", "example.com,10.20.0.0/16", "QUANTUMSSL_ALLOWED_PORTS", "25", "QUANTUMSSL_ALLOW_PRIVATE", "true",
		"QUANTUMSSL_DENY_CIDRS", "10.20.99.0/24", "QUANTUMSSL_CHECK_REVOCATION", "1",
		"QUANTUMSSL_RATE_LIMIT_USER", "5", "QUANTUMSSL_RATE_LIMIT_IP", "7", "QUANTUMSSL_TARGET_INTERVAL", "1m",
		"QUANTUMSSL_CACHE_TTL", "2h", "QUANTUMSSL_IP_RETENTION_DAYS", "7", "QUANTUMSSL_MAX_CONCURRENT", "8",
		"QUANTUMSSL_PROFILE", "nist", "QUANTUMSSL_RETENTION_DAYS", "30", "QUANTUMSSL_DOWNLOADS_DIR", "/dl",
		"QUANTUMSSL_AUDIT_RETENTION_DAYS", "7", "QUANTUMSSL_AUDIT_MAX_ROWS", "10000",
	), Overrides{Listen: "[::1]:9001", DataDir: "/tmp/pqc"})
	require.NoError(t, err)
	assert.Equal(t, "[::1]:9001", c.Listen, "flags override env (G13)")
	assert.Equal(t, "/tmp/pqc", c.DataDir)
	assert.Equal(t, AuthProxy, c.AuthMode)
	assert.Equal(t, "X-Auth-User", c.ProxyUserHeader)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("192.0.2.1/32")}, c.TrustedProxies)
	assert.Equal(t, []string{"alice", "bob"}, c.ProxyAdmins)
	assert.Len(t, c.AdminCIDRs, 2)
	assert.Contains(t, c.Policy.Ports(), 25)
	assert.True(t, c.Policy.CheckRevocation())
	_, ok := c.Policy.CheckAddr(netip.MustParseAddr("10.20.99.1"))
	assert.False(t, ok, "QUANTUMSSL_DENY_CIDRS reaches the policy")
	assert.Equal(t, Rate{5, time.Hour, 10}, c.Limits.User)
	assert.Equal(t, 7, c.Limits.IP.Per)
	assert.Equal(t, time.Minute, c.TargetInterval)
	assert.Equal(t, 2*time.Hour, c.CacheTTL)
	assert.Equal(t, 7, c.IPRetentionDays)
	assert.Equal(t, 8, c.MaxConcurrent)
	assert.Equal(t, 7, c.AuditRetentionDays)
	assert.Equal(t, 10000, c.AuditMaxRows)
	assert.Equal(t, rules.NIST, c.Profile)
	assert.False(t, c.AdminTokenMatches(testAdminToken), "no admin token in proxy mode")
}

func TestLoadConfig_Public(t *testing.T) {
	t.Parallel()
	c, warn, err := LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME", "quantumssl.eu", "QUANTUMSSL_ADMIN_CIDRS", "any",
		"QUANTUMSSL_PUBLIC_API", "true", "QUANTUMSSL_ALLOWED_TARGETS", "ours.example.net",
		"QUANTUMSSL_PUBLIC_SCAN_RATE", "20", "QUANTUMSSL_PUBLIC_SCAN_BURST", "4", "QUANTUMSSL_PUBLIC_UPLOAD_RATE", "40",
		"QUANTUMSSL_PUBLIC_UPLOAD_BURST", "6", "QUANTUMSSL_PUBLIC_LOOKUP_RATE", "100", "QUANTUMSSL_PUBLIC_LOOKUP_BURST", "30",
		"QUANTUMSSL_PUBLIC_REPORT_RATE", "120", "QUANTUMSSL_PUBLIC_REPORT_BURST", "15"), Overrides{})
	require.NoError(t, err)
	assert.Equal(t, ssrf.Public, c.Mode)
	assert.True(t, c.PublicAPI)
	assert.Equal(t, []int{443}, c.Policy.Ports(), "public port default (§9.7)")
	assert.True(t, c.Policy.Restricted())
	assert.Equal(t, Rate{20, time.Hour, 4}, c.Limits.PublicScan)
	assert.Equal(t, Rate{40, time.Hour, 6}, c.Limits.PublicUpload)
	assert.Equal(t, Rate{100, time.Minute, 30}, c.Limits.PublicLookup)
	assert.Equal(t, Rate{120, time.Hour, 15}, c.Limits.PublicReport, "G39")
	joined := strings.Join(warn, "\n")
	assert.Contains(t, joined, "QUANTUMSSL_TRUSTED_PROXIES", "warning: no trusted proxies in public mode")
	assert.Contains(t, joined, "limited to the allowlist (G17)")

	_, warn, err = LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_PUBLIC_HOSTNAME", "quantumssl.eu", "QUANTUMSSL_ADMIN_CIDRS", "10.9.0.0/16", "QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X-User",
		"QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16"), Overrides{})
	require.NoError(t, err)
	assert.Contains(t, strings.Join(warn, "\n"), "must strip any X-User header the client sends (G19)")
}

func TestLoadConfig_Refusals(t *testing.T) {
	t.Parallel()
	tok := []string{"QUANTUMSSL_ADMIN_TOKEN", testAdminToken}
	cases := []struct {
		name string
		kv   []string
		want string
	}{
		{"unknown mode", append(tok, "QUANTUMSSL_MODE", "open"), "QUANTUMSSL_MODE"},
		{"unknown auth", append(tok, "QUANTUMSSL_AUTH_MODE", "ldap"), "want token, proxy or none"},
		{"token missing", nil, "QUANTUMSSL_ADMIN_TOKEN is required"},
		{"token short", []string{"QUANTUMSSL_ADMIN_TOKEN", "short"}, "32 to 512"},
		{"token with space", []string{"QUANTUMSSL_ADMIN_TOKEN", strings.Repeat("a", 20) + " " + strings.Repeat("b", 20)}, "printable"},
		{"proxy without header", []string{"QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16"}, "PROXY_USER_HEADER is required"},
		{"proxy without trusted", []string{"QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X-User"}, "TRUSTED_PROXIES is required"},
		{"proxy reserved header", []string{"QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "authorization", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16"}, "not a usable header"},
		{"proxy bad header", []string{"QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X User", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16"}, "not a usable header"},
		{"trusted proxies too wide", append(tok, "QUANTUMSSL_TRUSTED_PROXIES", "0.0.0.0/0"), "too wide"},
		{"proxy admin empty", append(tok, "QUANTUMSSL_PROXY_ADMINS", "alice,,bob"), "PROXY_ADMINS"},
		{"none on all interfaces", []string{"QUANTUMSSL_AUTH_MODE", "none"}, "loopback listen address"},
		{"none on 0.0.0.0", []string{"QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "0.0.0.0:8080"}, "loopback listen address"},
		{"none on [::]", []string{"QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "[::]:8080"}, "loopback listen address"},
		{"none in public", []string{"QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "127.0.0.1:8080"}, "not allowed in public mode"},
		{"bad listen", append(tok, "QUANTUMSSL_LISTEN", "8080"), "QUANTUMSSL_LISTEN"},
		{"bad listen port", append(tok, "QUANTUMSSL_LISTEN", ":99999"), "QUANTUMSSL_LISTEN"},
		{"data dir", append(tok, "QUANTUMSSL_DATA_DIR", "/data?x"), "QUANTUMSSL_DATA_DIR"},
		{"public private", append(tok, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ALLOW_PRIVATE", "true"), "ALLOW_PRIVATE"},
		{"public revocation", append(tok, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_CHECK_REVOCATION", "true"), "CHECK_REVOCATION"},
		{"public port", append(tok, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ALLOWED_PORTS", "22"), "TLS service ports"},
		{"public CIDR allowlist", append(tok, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ALLOWED_TARGETS", "10.0.0.0/8"), "CIDR entries"},
		{"public api internal", append(tok, "QUANTUMSSL_PUBLIC_API", "true"), "only allowed in public mode"},
		{"bad bool", append(tok, "QUANTUMSSL_ALLOW_PRIVATE", "maybe"), "want true or false"},
		{"bad bool api", append(tok, "QUANTUMSSL_PUBLIC_API", "y"), "want true or false"},
		{"bad bool revocation", append(tok, "QUANTUMSSL_CHECK_REVOCATION", "on"), "want true or false"},
		{"admin cidrs", append(tok, "QUANTUMSSL_ADMIN_CIDRS", "10.0.0.1/8"), "QUANTUMSSL_ADMIN_CIDRS"},
		{"admin cidrs junk", append(tok, "QUANTUMSSL_ADMIN_CIDRS", "office"), "QUANTUMSSL_ADMIN_CIDRS"},
		{"allowlist", append(tok, "QUANTUMSSL_ALLOWED_TARGETS", "com"), "single-label"},
		{"deny", append(tok, "QUANTUMSSL_DENY_CIDRS", "::/0"), "QUANTUMSSL_DENY_CIDRS"},
		{"port", append(tok, "QUANTUMSSL_ALLOWED_PORTS", "0"), "QUANTUMSSL_ALLOWED_PORTS"},
		{"rate user", append(tok, "QUANTUMSSL_RATE_LIMIT_USER", "0"), "QUANTUMSSL_RATE_LIMIT_USER"},
		{"rate ip", append(tok, "QUANTUMSSL_RATE_LIMIT_IP", "x"), "QUANTUMSSL_RATE_LIMIT_IP"},
		{"public burst", append(tok, "QUANTUMSSL_PUBLIC_SCAN_BURST", "101"), "QUANTUMSSL_PUBLIC_SCAN_BURST"},
		{"interval short", append(tok, "QUANTUMSSL_TARGET_INTERVAL", "30s"), "QUANTUMSSL_TARGET_INTERVAL"},
		{"interval long", append(tok, "QUANTUMSSL_TARGET_INTERVAL", "25h"), "QUANTUMSSL_TARGET_INTERVAL"},
		{"cache ttl", append(tok, "QUANTUMSSL_CACHE_TTL", "forever"), "QUANTUMSSL_CACHE_TTL"},
		{"ip retention", append(tok, "QUANTUMSSL_IP_RETENTION_DAYS", "0"), "QUANTUMSSL_IP_RETENTION_DAYS"},
		{"workers", append(tok, "QUANTUMSSL_MAX_CONCURRENT", "33"), "QUANTUMSSL_MAX_CONCURRENT"},
		{"profile", append(tok, "QUANTUMSSL_PROFILE", "fips"), "QUANTUMSSL_PROFILE"},
		{"retention", append(tok, "QUANTUMSSL_RETENTION_DAYS", "-1"), "QUANTUMSSL_RETENTION_DAYS"},
		{"audit retention low", append(tok, "QUANTUMSSL_AUDIT_RETENTION_DAYS", "6"), "QUANTUMSSL_AUDIT_RETENTION_DAYS"},
		{"audit retention high", append(tok, "QUANTUMSSL_AUDIT_RETENTION_DAYS", "3651"), "QUANTUMSSL_AUDIT_RETENTION_DAYS"},
		{"audit rows low", append(tok, "QUANTUMSSL_AUDIT_MAX_ROWS", "9999"), "QUANTUMSSL_AUDIT_MAX_ROWS"},
		{"audit rows high", append(tok, "QUANTUMSSL_AUDIT_MAX_ROWS", "100000001"), "QUANTUMSSL_AUDIT_MAX_ROWS"},
		{"report rate", append(tok, "QUANTUMSSL_PUBLIC_REPORT_RATE", "0"), "QUANTUMSSL_PUBLIC_REPORT_RATE"},
		{"report burst", append(tok, "QUANTUMSSL_PUBLIC_REPORT_BURST", "1001"), "QUANTUMSSL_PUBLIC_REPORT_BURST"},
	}
	for _, c := range cases {
		cfg, _, err := LoadConfig(env(c.kv...), Overrides{})
		assert.Nil(t, cfg, c.name)
		assert.ErrorContains(t, err, c.want, c.name)
		if err != nil {
			assert.NotContains(t, err.Error(), testAdminToken, "%s: the token is never echoed", c.name)
		}
	}
	// Several problems are reported together.
	_, _, err := LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_PROFILE", "x"), Overrides{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "QUANTUMSSL_PROFILE")
	assert.Contains(t, err.Error(), "not allowed in public mode")
}

// A6: none is accepted on loopback only.
func TestLoadConfig_NoneOnLoopback(t *testing.T) {
	t.Parallel()
	for _, l := range []string{"127.0.0.1:8080", "[::1]:8080", "localhost:8080", "LOCALHOST:8080", "127.1.2.3:80"} {
		c, warn, err := LoadConfig(env("QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", l), Overrides{})
		require.NoError(t, err, l)
		assert.Equal(t, AuthNone, c.AuthMode)
		assert.Contains(t, strings.Join(warn, "\n"), "authentication is disabled")
	}
	_, _, err := LoadConfig(env("QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "127.0.0.1:8080"), Overrides{Listen: ":8080"})
	assert.ErrorContains(t, err, "loopback", "the --listen flag is checked too")
}

func TestLoadConfig_UnknownVariables(t *testing.T) {
	t.Parallel()
	_, warn, err := LoadConfig(env("QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_ALLOWED_TARGET", "example.com",
		"QUANTUMSSL_TOKEN", "cli", "QUANTUMSSL_P12_PASSWORD", "cli"), Overrides{})
	require.NoError(t, err)
	joined := strings.Join(warn, "\n")
	assert.Contains(t, joined, "QUANTUMSSL_ALLOWED_TARGET is ignored")
	assert.NotContains(t, joined, "QUANTUMSSL_TOKEN", "the CLI's own variables are known")
	assert.NotContains(t, joined, "P12")
}

// The effective configuration never contains the admin token (plan §3).
func TestConfig_LogValue(t *testing.T) {
	t.Parallel()
	c, _, err := LoadConfig(env("QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_ALLOWED_TARGETS", "example.com",
		"QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16"), Overrides{})
	require.NoError(t, err)
	var b strings.Builder
	slog.New(slog.NewJSONHandler(&b, nil)).Info("config", "config", c)
	out := b.String()
	assert.NotContains(t, out, testAdminToken)
	assert.Contains(t, out, `"admin_token":"set"`)
	assert.Contains(t, out, `"allowed_targets":"example.com"`)
	assert.Contains(t, out, `"trusted_proxies":"10.0.0.0/16"`)
}

// D-099: the public default profile is NIST; CNSA 2.0 stays selectable and configurable.
func TestLoadConfig_PublicDefaultProfile(t *testing.T) {
	t.Parallel()
	c, _, err := LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME", "quantumssl.eu", "QUANTUMSSL_ADMIN_CIDRS", "any"), Overrides{})
	require.NoError(t, err)
	assert.Equal(t, rules.NIST, c.Profile)
	c, _, err = LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME", "quantumssl.eu", "QUANTUMSSL_ADMIN_CIDRS", "any", "QUANTUMSSL_PROFILE", "cnsa2"), Overrides{})
	require.NoError(t, err)
	assert.Equal(t, rules.CNSA2, c.Profile)
}

// D-101: the trusted edge, the public host name and ADMIN_CIDRS=any.
func TestLoadConfig_EdgeHostnameAdminAny(t *testing.T) {
	t.Parallel()
	base := []string{"QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_ADMIN_CIDRS", "any"}
	c, _, err := LoadConfig(env(append(base, "QUANTUMSSL_PUBLIC_HOSTNAME", "QuantumSSL.eu., 127.0.0.1",
		"QUANTUMSSL_TRUSTED_PROXIES", "172.18.0.0/16", "QUANTUMSSL_TRUSTED_EDGE", "104.16.0.0/13,2a06:98c0::/29")...), Overrides{})
	require.NoError(t, err)
	assert.Equal(t, []string{"quantumssl.eu", "127.0.0.1"}, c.PublicHostnames)
	assert.Len(t, c.TrustedEdge, 2)
	var b strings.Builder
	slog.New(slog.NewJSONHandler(&b, nil)).Info("c", "c", c)
	assert.Contains(t, b.String(), `"admin_cidrs":"any"`)
	assert.Contains(t, b.String(), `"trusted_edge":"104.16.0.0/13,2a06:98c0::/29"`)

	for _, bad := range []struct {
		kv   []string
		want string
	}{
		{[]string{"QUANTUMSSL_MODE", "public", "QUANTUMSSL_PAGES_DIR", testPages, "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_ADMIN_CIDRS", "any"}, "QUANTUMSSL_PUBLIC_HOSTNAME is required"},
		{append(append([]string{}, base...), "QUANTUMSSL_PUBLIC_HOSTNAME", "https://quantumssl.eu"), "QUANTUMSSL_PUBLIC_HOSTNAME entry"},
		{append(append([]string{}, base...), "QUANTUMSSL_PUBLIC_HOSTNAME", "q.eu", "QUANTUMSSL_TRUSTED_EDGE", "104.16.0.0/13"), "needs QUANTUMSSL_TRUSTED_PROXIES"},
		{append(append([]string{}, base...), "QUANTUMSSL_PUBLIC_HOSTNAME", "q.eu", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16", "QUANTUMSSL_TRUSTED_EDGE", "0.0.0.0/0"), "QUANTUMSSL_TRUSTED_EDGE"},
	} {
		_, _, err := LoadConfig(env(bad.kv...), Overrides{})
		assert.ErrorContains(t, err, bad.want)
	}
	_, warn, err := LoadConfig(env("QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X-User", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16"), Overrides{})
	require.NoError(t, err)
	assert.Contains(t, strings.Join(warn, "\n"), "must replace (not append to) any X-User header", "L6: warned in internal mode too")
}
