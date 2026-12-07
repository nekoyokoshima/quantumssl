// Package server is the QuantumSSL web portal (SPEC §9, docs/plans/phase-3a.md).
package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
)

// AuthMode is QUANTUMSSL_AUTH_MODE (plan §6).
type AuthMode string

// Auth modes.
const (
	AuthToken AuthMode = "token"
	AuthProxy AuthMode = "proxy"
	AuthNone  AuthMode = "none"
)

// MinAdminToken is the shortest accepted QUANTUMSSL_ADMIN_TOKEN (plan §3).
const MinAdminToken = 32

// Rate is a token-bucket limit: Per events per Period, with a burst.
type Rate struct {
	Per    int
	Period time.Duration
	Burst  int
}

// Limits are the rate limits (plan §12, SPEC §9.7).
type Limits struct {
	User, IP     Rate // scans and uploads per authenticated user and per client IP
	Login        Rate // login attempts per client IP
	PublicScan   Rate // anonymous scans per client IP (public mode)
	PublicUpload Rate // anonymous uploads per client IP (public mode)
	PublicLookup Rate // anonymous API lookups per client IP (public mode, PUBLIC_API)
	PublicReport Rate // anonymous report downloads per client IP (public mode, G39)
}

// Config is the validated portal configuration (plan §3). It never holds a secret: the admin
// token is kept only as its SHA-256.
type Config struct {
	Mode            ssrf.Mode
	Listen          string
	DataDir         string
	AuthMode        AuthMode
	adminTokenHash  [sha256.Size]byte
	adminTokenSet   bool
	ProxyUserHeader string
	TrustedProxies  []netip.Prefix // the direct peer (for example the reverse proxy's Docker network)
	TrustedEdge     []netip.Prefix // one more hop, verified (for example Cloudflare's ranges; D-101)
	ProxyAdmins     []string
	AdminCIDRs      []netip.Prefix
	AdminAny        bool     // QUANTUMSSL_ADMIN_CIDRS=any (public mode: explicit, warned and audited)
	PublicHostnames []string // the Host values the portal answers to (M3, D-101); empty = any (warned)
	PublicAPI       bool
	Policy          *ssrf.Policy
	Limits          Limits
	TargetInterval  time.Duration
	CacheTTL        time.Duration
	IPRetentionDays int
	// AuditRetentionDays and AuditMaxRows bound the audit log (G34, review I3).
	AuditRetentionDays int
	AuditMaxRows       int
	MaxConcurrent      int
	Profile            rules.Profile
	RetentionDays      int
	DownloadsDir       string
	DockerImage        string // QUANTUMSSL_DOCKER_IMAGE: shown as a docker pull line (G41)
	PagesDir           string // QUANTUMSSL_PAGES_DIR: the operator's own pages (D-143)
	sitePages          []sitePage

	// raw values kept for the effective-configuration log (no secrets)
	allowedTargets, allowedPorts, denyCIDRs string
	allowPrivate, checkRevocation           bool
}

// Overrides are the serve flags, which win over the environment (G13).
type Overrides struct {
	Listen  string
	DataDir string
}

// knownVars are the QUANTUMSSL_ variables the portal reads, plus the CLI's own (QUANTUMSSL_TOKEN is
// Phase 5's --report-to, QUANTUMSSL_P12_PASSWORD the cert command's).
var knownVars = []string{
	"QUANTUMSSL_MODE", "QUANTUMSSL_LISTEN", "QUANTUMSSL_DATA_DIR", "QUANTUMSSL_AUTH_MODE", "QUANTUMSSL_ADMIN_TOKEN",
	"QUANTUMSSL_PROXY_USER_HEADER", "QUANTUMSSL_TRUSTED_PROXIES", "QUANTUMSSL_TRUSTED_EDGE", "QUANTUMSSL_PUBLIC_HOSTNAME", "QUANTUMSSL_PROXY_ADMINS", "QUANTUMSSL_ADMIN_CIDRS",
	"QUANTUMSSL_PUBLIC_API", "QUANTUMSSL_ALLOWED_TARGETS", "QUANTUMSSL_ALLOWED_PORTS", "QUANTUMSSL_ALLOW_PRIVATE",
	"QUANTUMSSL_DENY_CIDRS", "QUANTUMSSL_CHECK_REVOCATION", "QUANTUMSSL_RATE_LIMIT_USER", "QUANTUMSSL_RATE_LIMIT_IP",
	"QUANTUMSSL_PUBLIC_SCAN_RATE", "QUANTUMSSL_PUBLIC_SCAN_BURST", "QUANTUMSSL_PUBLIC_UPLOAD_RATE",
	"QUANTUMSSL_PUBLIC_UPLOAD_BURST", "QUANTUMSSL_PUBLIC_LOOKUP_RATE", "QUANTUMSSL_PUBLIC_LOOKUP_BURST",
	"QUANTUMSSL_TARGET_INTERVAL", "QUANTUMSSL_CACHE_TTL", "QUANTUMSSL_IP_RETENTION_DAYS", "QUANTUMSSL_MAX_CONCURRENT",
	"QUANTUMSSL_AUDIT_RETENTION_DAYS", "QUANTUMSSL_AUDIT_MAX_ROWS", "QUANTUMSSL_PUBLIC_REPORT_RATE", "QUANTUMSSL_PUBLIC_REPORT_BURST",
	"QUANTUMSSL_PROFILE", "QUANTUMSSL_RETENTION_DAYS", "QUANTUMSSL_DOWNLOADS_DIR", "QUANTUMSSL_DOCKER_IMAGE", "QUANTUMSSL_PAGES_DIR",
	"QUANTUMSSL_TOKEN", "QUANTUMSSL_P12_PASSWORD",
}

// headers a proxy user header must never be: they carry credentials or routing the server
// interprets itself.
var reservedHeaders = []string{"Authorization", "Cookie", "Host", "X-Forwarded-For", "X-Forwarded-Proto",
	"X-Forwarded-Host", "X-Real-Ip", "Forwarded", "Content-Type", "Content-Length", "X-Request-Id"}

// LoadConfig reads and validates the configuration (plan §3). environ is os.Environ(): it is used
// to warn about unknown QUANTUMSSL_ variables (a typo would otherwise silently weaken a rule). The
// returned warnings are logged at startup; an error refuses to start.
func LoadConfig(environ []string, o Overrides) (*Config, []string, error) {
	env := map[string]string{}
	var warnings []string
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(k, "QUANTUMSSL_") {
			continue
		}
		if !slices.Contains(knownVars, k) {
			warnings = append(warnings, fmt.Sprintf("unknown variable %s is ignored (check its spelling)", k))
			continue
		}
		env[k] = v
	}
	get := func(k, def string) string {
		if v, ok := env[k]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}
	c := &Config{}
	var errs []string
	fail := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	c.Mode = ssrf.Mode(get("QUANTUMSSL_MODE", string(ssrf.Internal)))
	public := c.Mode == ssrf.Public
	c.Listen = get("QUANTUMSSL_LISTEN", ":8080")
	if o.Listen != "" {
		c.Listen = o.Listen
	}
	c.DataDir = get("QUANTUMSSL_DATA_DIR", "/var/lib/quantumssl")
	if o.DataDir != "" {
		c.DataDir = o.DataDir
	}
	if strings.ContainsAny(c.DataDir, "?#") {
		fail("QUANTUMSSL_DATA_DIR must not contain '?' or '#'")
	}
	listenHost, listenErr := parseListen(c.Listen)
	if listenErr != nil {
		fail("QUANTUMSSL_LISTEN %q: %v", c.Listen, listenErr)
	}
	var err error

	c.AuthMode = AuthMode(get("QUANTUMSSL_AUTH_MODE", string(AuthToken)))
	if tok, ok := env["QUANTUMSSL_ADMIN_TOKEN"]; ok && tok != "" {
		c.adminTokenHash, c.adminTokenSet = sha256.Sum256([]byte(tok)), true
		if len(tok) < MinAdminToken || len(tok) > 512 || !printable(tok) {
			fail("QUANTUMSSL_ADMIN_TOKEN must be %d to 512 printable ASCII characters", MinAdminToken)
		}
	}
	c.ProxyUserHeader = http.CanonicalHeaderKey(get("QUANTUMSSL_PROXY_USER_HEADER", ""))
	if c.TrustedProxies, err = ssrf.ParseTrustedProxies(get("QUANTUMSSL_TRUSTED_PROXIES", "")); err != nil {
		fail("%v", err)
	}
	if c.TrustedEdge, err = ssrf.ParseTrustedProxies(get("QUANTUMSSL_TRUSTED_EDGE", "")); err != nil {
		fail("%v", strings.Replace(err.Error(), "QUANTUMSSL_TRUSTED_PROXIES", "QUANTUMSSL_TRUSTED_EDGE", 1))
	} else if len(c.TrustedEdge) > 0 && len(c.TrustedProxies) == 0 {
		fail("QUANTUMSSL_TRUSTED_EDGE needs QUANTUMSSL_TRUSTED_PROXIES (the direct peer that appends the edge's address)")
	}
	for _, u := range splitList(get("QUANTUMSSL_PROXY_ADMINS", "")) {
		if !validUser(u) {
			fail("QUANTUMSSL_PROXY_ADMINS entry %q: at most 128 printable characters", u)
		}
		c.ProxyAdmins = append(c.ProxyAdmins, u)
	}
	switch c.AuthMode {
	case AuthToken:
		if !c.adminTokenSet {
			fail("QUANTUMSSL_ADMIN_TOKEN is required in token mode")
		}
	case AuthProxy:
		switch {
		case c.ProxyUserHeader == "":
			fail("QUANTUMSSL_PROXY_USER_HEADER is required in proxy mode")
		case !validHeaderName(c.ProxyUserHeader) || slices.Contains(reservedHeaders, c.ProxyUserHeader):
			fail("QUANTUMSSL_PROXY_USER_HEADER %q is not a usable header name", c.ProxyUserHeader)
		}
		if len(c.TrustedProxies) == 0 {
			fail("QUANTUMSSL_TRUSTED_PROXIES is required in proxy mode")
		}
	case AuthNone:
		if public {
			fail("QUANTUMSSL_AUTH_MODE=none is not allowed in public mode: admin is always authenticated (SPEC §9.7)")
		} else if listenErr == nil && !loopbackHost(listenHost) {
			fail("QUANTUMSSL_AUTH_MODE=none needs a loopback listen address such as 127.0.0.1:8080 (A6); got %q", c.Listen)
		}
	default:
		fail("QUANTUMSSL_AUTH_MODE %q: want token, proxy or none", c.AuthMode)
	}

	switch v := get("QUANTUMSSL_ADMIN_CIDRS", ""); {
	case strings.EqualFold(v, "any"):
		c.AdminAny = true
	case v == "" && public:
		fail("QUANTUMSSL_ADMIN_CIDRS is required in public mode: list the client ranges allowed to reach /admin, /login and /logout, or set it to \"any\" explicitly (D-101)")
	default:
		if c.AdminCIDRs, err = parseCIDRs("QUANTUMSSL_ADMIN_CIDRS", v); err != nil {
			fail("%v", err)
		}
	}
	for _, h := range splitListRaw(get("QUANTUMSSL_PUBLIC_HOSTNAME", "")) {
		hh, herr := ssrf.ParseHost(h)
		if herr != nil {
			fail("QUANTUMSSL_PUBLIC_HOSTNAME entry %q: not a host name or IP address", h)
			continue
		}
		c.PublicHostnames = append(c.PublicHostnames, hh.String())
	}
	if public && len(c.PublicHostnames) == 0 {
		fail("QUANTUMSSL_PUBLIC_HOSTNAME is required in public mode: the host name the portal is served at, such as quantumssl.eu (D-101)")
	}
	if c.PublicAPI, err = parseBool("QUANTUMSSL_PUBLIC_API", get("QUANTUMSSL_PUBLIC_API", "false")); err != nil {
		fail("%v", err)
	} else if c.PublicAPI && !public {
		fail("QUANTUMSSL_PUBLIC_API is only allowed in public mode (G18)")
	}

	c.allowedTargets = get("QUANTUMSSL_ALLOWED_TARGETS", "")
	c.allowedPorts = get("QUANTUMSSL_ALLOWED_PORTS", "")
	c.denyCIDRs = get("QUANTUMSSL_DENY_CIDRS", "")
	if c.allowPrivate, err = parseBool("QUANTUMSSL_ALLOW_PRIVATE", get("QUANTUMSSL_ALLOW_PRIVATE", "false")); err != nil {
		fail("%v", err)
	}
	if c.checkRevocation, err = parseBool("QUANTUMSSL_CHECK_REVOCATION", get("QUANTUMSSL_CHECK_REVOCATION", "false")); err != nil {
		fail("%v", err)
	}
	if c.Policy, err = ssrf.NewPolicy(ssrf.Config{Mode: c.Mode, AllowedTargets: c.allowedTargets, AllowedPorts: c.allowedPorts,
		AllowPrivate: c.allowPrivate, CheckRevocation: c.checkRevocation, DenyCIDRs: c.denyCIDRs}); err != nil {
		fail("%v", err)
	}

	num := func(k, def string, lo, hi int) int {
		n, err := strconv.Atoi(get(k, def))
		if err != nil || n < lo || n > hi {
			fail("%s must be a whole number from %d to %d", k, lo, hi)
		}
		return n
	}
	dur := func(k, def string, lo, hi time.Duration) time.Duration {
		d, err := time.ParseDuration(get(k, def))
		if err != nil || d < lo || d > hi {
			fail("%s must be a duration from %s to %s, such as 10m", k, lo, hi)
		}
		return d
	}
	c.Limits = Limits{
		User:         Rate{Per: num("QUANTUMSSL_RATE_LIMIT_USER", "30", 1, 10000), Period: time.Hour, Burst: 10},
		IP:           Rate{Per: num("QUANTUMSSL_RATE_LIMIT_IP", "60", 1, 10000), Period: time.Hour, Burst: 10},
		Login:        Rate{Per: 10, Period: time.Minute, Burst: 10},
		PublicScan:   Rate{Per: num("QUANTUMSSL_PUBLIC_SCAN_RATE", "10", 1, 1000), Period: time.Hour, Burst: num("QUANTUMSSL_PUBLIC_SCAN_BURST", "3", 1, 100)},
		PublicUpload: Rate{Per: num("QUANTUMSSL_PUBLIC_UPLOAD_RATE", "30", 1, 1000), Period: time.Hour, Burst: num("QUANTUMSSL_PUBLIC_UPLOAD_BURST", "5", 1, 100)},
		PublicLookup: Rate{Per: num("QUANTUMSSL_PUBLIC_LOOKUP_RATE", "60", 1, 10000), Period: time.Minute, Burst: num("QUANTUMSSL_PUBLIC_LOOKUP_BURST", "20", 1, 1000)},
		PublicReport: Rate{Per: num("QUANTUMSSL_PUBLIC_REPORT_RATE", "60", 1, 10000), Period: time.Hour, Burst: num("QUANTUMSSL_PUBLIC_REPORT_BURST", "10", 1, 1000)},
	}
	// At most an hour: a "Do not keep" scan is deleted then, and its window would end early (R8-I1).
	c.TargetInterval = dur("QUANTUMSSL_TARGET_INTERVAL", "10m", time.Minute, doNotKeepFor)
	c.CacheTTL = dur("QUANTUMSSL_CACHE_TTL", "1h", time.Minute, 7*24*time.Hour)
	c.IPRetentionDays = num("QUANTUMSSL_IP_RETENTION_DAYS", "30", 1, 365)
	c.AuditRetentionDays = num("QUANTUMSSL_AUDIT_RETENTION_DAYS", "90", 7, 3650)
	c.AuditMaxRows = num("QUANTUMSSL_AUDIT_MAX_ROWS", "1000000", 10000, 100000000)
	c.MaxConcurrent = num("QUANTUMSSL_MAX_CONCURRENT", "4", 1, 32)
	c.RetentionDays = num("QUANTUMSSL_RETENTION_DAYS", "365", 1, 3650)
	c.DownloadsDir = get("QUANTUMSSL_DOWNLOADS_DIR", "/srv/downloads")
	if c.DockerImage = get("QUANTUMSSL_DOCKER_IMAGE", ""); c.DockerImage != "" && !dockerImageRE.MatchString(c.DockerImage) {
		fail("QUANTUMSSL_DOCKER_IMAGE must be an image name of at most 255 letters, digits and ./:_@-")
	}
	c.PagesDir = get("QUANTUMSSL_PAGES_DIR", "")
	if c.sitePages, err = loadSitePages(c.PagesDir, public); err != nil {
		fail("%v", err)
	}
	defProfile := rules.CNSA2
	if public {
		defProfile = rules.NIST // owner's decision (D-099): the public default is NIST; CNSA 2.0 stays selectable
	}
	switch p := rules.Profile(get("QUANTUMSSL_PROFILE", string(defProfile))); p {
	case rules.CNSA2, rules.NIST:
		c.Profile = p
	default:
		fail("QUANTUMSSL_PROFILE %q: want cnsa2 or nist", p)
	}

	if len(errs) > 0 {
		return nil, warnings, fmt.Errorf("invalid configuration:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return c, append(warnings, c.warnings()...), nil
}

func (c *Config) warnings() []string {
	var w []string
	if c.AdminAny {
		w = append(w, "QUANTUMSSL_ADMIN_CIDRS=any: /admin, and in public mode /login and /logout, are reachable from every address")
	}
	if len(c.PublicHostnames) == 0 && c.AuthMode != AuthNone {
		w = append(w, "QUANTUMSSL_PUBLIC_HOSTNAME is unset: the portal answers to any Host header (DNS rebinding); set the name it is served at")
	}
	if c.AuthMode == AuthProxy && c.Mode != ssrf.Public {
		w = append(w, "proxy mode: the reverse proxy must replace (not append to) any "+c.ProxyUserHeader+" header the client sends; several values are refused")
	}
	switch c.AuthMode {
	case AuthToken:
		w = append(w, "token mode: serve the portal only behind a TLS-terminating proxy; tokens and session cookies must not travel over plain HTTP (A4)")
	case AuthNone:
		w = append(w, "authentication is disabled (QUANTUMSSL_AUTH_MODE=none): every visitor has every scope")
	}
	if c.Mode != ssrf.Public {
		return w
	}
	if len(c.TrustedProxies) == 0 {
		w = append(w, "public mode without QUANTUMSSL_TRUSTED_PROXIES: behind a CDN or reverse proxy every visitor shares the proxy's rate-limit bucket")
	}
	if c.AuthMode == AuthProxy {
		w = append(w, "public proxy mode: the reverse proxy must strip any "+c.ProxyUserHeader+" header the client sends (G19)")
	}
	if c.Policy.Restricted() {
		w = append(w, "QUANTUMSSL_ALLOWED_TARGETS is set: public scans are limited to the allowlist (G17)")
	}
	return w
}

// AdminTokenMatches reports whether tok is the bootstrap admin token, in constant time.
func (c *Config) AdminTokenMatches(tok string) bool {
	if !c.adminTokenSet {
		return false
	}
	h := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(h[:], c.adminTokenHash[:]) == 1
}

// LogValue is the effective configuration for the startup log: secrets appear only as set or
// unset.
func (c *Config) LogValue() slog.Value {
	setUnset := func(b bool) string {
		if b {
			return "set"
		}
		return "unset"
	}
	prefixes := func(ps []netip.Prefix) string {
		s := make([]string, len(ps))
		for i, p := range ps {
			s[i] = p.String()
		}
		return strings.Join(s, ",")
	}
	return slog.GroupValue(
		slog.String("mode", string(c.Mode)), slog.String("listen", c.Listen), slog.String("data_dir", c.DataDir),
		slog.String("auth_mode", string(c.AuthMode)), slog.String("admin_token", setUnset(c.adminTokenSet)),
		slog.String("proxy_user_header", c.ProxyUserHeader), slog.String("trusted_proxies", prefixes(c.TrustedProxies)),
		slog.String("trusted_edge", prefixes(c.TrustedEdge)), slog.String("public_hostname", strings.Join(c.PublicHostnames, ",")),
		slog.String("proxy_admins", strings.Join(c.ProxyAdmins, ",")), slog.String("admin_cidrs", adminCIDRsText(c)),
		slog.Bool("public_api", c.PublicAPI), slog.String("allowed_targets", c.allowedTargets),
		slog.Any("ports", c.Policy.Ports()), slog.Bool("allow_private", c.allowPrivate),
		slog.String("deny_cidrs", c.denyCIDRs), slog.Bool("check_revocation", c.checkRevocation),
		slog.Int("rate_limit_user", c.Limits.User.Per), slog.Int("rate_limit_ip", c.Limits.IP.Per),
		slog.String("target_interval", c.TargetInterval.String()), slog.Int("max_concurrent", c.MaxConcurrent),
		slog.String("profile", string(c.Profile)), slog.Int("retention_days", c.RetentionDays),
		slog.String("cache_ttl", c.CacheTTL.String()), slog.Int("ip_retention_days", c.IPRetentionDays),
		slog.Int("audit_retention_days", c.AuditRetentionDays), slog.Int("audit_max_rows", c.AuditMaxRows),
		slog.Int("public_report_rate", c.Limits.PublicReport.Per),
		slog.String("downloads_dir", c.DownloadsDir), slog.String("docker_image", c.DockerImage),
		slog.String("pages_dir", c.PagesDir),
	)
}

// dockerImageRE is a docker image reference as the Downloads page prints it (G41).
var dockerImageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9./:_@-]{0,254}$`)

func parseListen(s string) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", err
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("port %q", port)
	}
	return host, nil
}

// loopbackHost: 127.0.0.0/8, ::1 or localhost (A6). An empty host (":8080") listens everywhere.
func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Zone() == "" && a.Unmap().IsLoopback()
}

func parseBool(k, v string) (bool, error) {
	switch strings.ToLower(v) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	}
	return false, fmt.Errorf("%s %q: want true or false", k, v)
}

func parseCIDRs(k, s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, e := range splitListRaw(s) {
		var p netip.Prefix
		if a, err := netip.ParseAddr(e); err == nil && a.Zone() == "" {
			p = netip.PrefixFrom(a, a.BitLen())
		} else if p, err = netip.ParsePrefix(e); err != nil || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("%s entry %q: not an IP address or CIDR", k, e)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("%s entry %q: write the network address, %s", k, e, p.Masked())
		}
		out = append(out, p)
	}
	return out, nil
}

// splitListRaw splits a comma list, keeping empty entries so that parsers can refuse them.
func splitListRaw(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func splitList(s string) []string { return splitListRaw(s) }

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validUser(u string) bool {
	if u == "" || len(u) > 128 {
		return false
	}
	for _, r := range u {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validHeaderName(h string) bool {
	if h == "" || len(h) > 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

// Summary is the effective configuration as one line (the server.start audit entry): the same
// values as LogValue, secrets only as set or unset.
func (c *Config) Summary() string {
	var b strings.Builder
	for _, a := range c.LogValue().Group() {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%v", a.Key, a.Value.Any())
	}
	return b.String()
}

func adminCIDRsText(c *Config) string {
	if c.AdminAny {
		return "any"
	}
	s := make([]string, len(c.AdminCIDRs))
	for i, p := range c.AdminCIDRs {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

// adminFingerprint identifies the bootstrap admin token without revealing it (a SHA-256 of its
// SHA-256), so sessions made with an old token can be dropped after a rotation (D-101, L2).
func (c *Config) adminFingerprint() string {
	if !c.adminTokenSet {
		return "none"
	}
	h := sha256.Sum256(c.adminTokenHash[:])
	return hex.EncodeToString(h[:])
}
