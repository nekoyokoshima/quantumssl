package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Scopes (plan §6).
const (
	scopeRead   = "read"
	scopeScan   = "scan"
	scopeAdmin  = "admin"
	scopeReport = "report"
)

// AllScopes are every scope a token can hold.
var AllScopes = []string{scopeRead, scopeScan, scopeAdmin, scopeReport}

// Actors (G27).
const (
	actorAnonymous = "anonymous"
	actorAdmin     = "admin"
)

// SessionLifetime is the absolute server-side session expiry (A3).
const SessionLifetime = 12 * time.Hour

// TokenPrefix starts every API token (plan §6).
const TokenPrefix = "qssl_"

// principal is who a request acts as.
type principal struct {
	actor   string
	scopes  []string
	session *store.Session // set for a browser session (token mode login)
	token   *store.Token   // set for a Bearer token from the database
	bearer  bool           // authenticated by Authorization: Bearer (no cookie auth, no CSRF)
}

func (p *principal) has(scope string) bool { return p != nil && slices.Contains(p.scopes, scope) }

type ctxKey int

const (
	principalKey ctxKey = iota
	infoKey
)

// reqInfo is filled in by the inner handlers for the access log, which runs outside them.
type reqInfo struct {
	p       *principal
	pattern string
}

func withInfo(ctx context.Context, ri *reqInfo) context.Context {
	return context.WithValue(ctx, infoKey, ri)
}

func infoFrom(r *http.Request) *reqInfo {
	ri, _ := r.Context().Value(infoKey).(*reqInfo)
	return ri
}

func principalFrom(r *http.Request) *principal {
	p, _ := r.Context().Value(principalKey).(*principal)
	return p
}

func withPrincipal(r *http.Request, p *principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey, p))
}

// NewToken returns a new API token and the SHA-256 that is stored (plan §6): "qssl_" plus 32
// random bytes, base64url. The token itself is shown once and never stored.
func (s *Server) NewToken() (string, []byte) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(s.rand, b); err != nil {
		panic(errors.Join(errors.New("server: random source failed"), err))
	}
	tok := TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(tok))
	return tok, h[:]
}

func hashOf(v string) []byte {
	h := sha256.Sum256([]byte(v))
	return h[:]
}

// authenticate sets the request's principal (plan §6), or nil when nobody is authenticated. It
// answers 401 itself only for a Bearer token that is wrong, so a bad token never falls back to
// anonymous access.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.principal(w, r)
		if !ok {
			if blocked, wait := s.login.blocked(rateKey(s.clientIP(r))); blocked {
				w.Header().Set("Retry-After", retryAfter(wait))
				s.fail(w, r, http.StatusTooManyRequests, "Too many failed attempts; try again later.")
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="QuantumSSL"`)
			s.fail(w, r, http.StatusUnauthorized, "The token is not valid.")
			return
		}
		if ri := infoFrom(r); ri != nil {
			ri.p = p
		}
		next.ServeHTTP(w, withPrincipal(r, p))
	})
}

func (s *Server) principal(w http.ResponseWriter, r *http.Request) (*principal, bool) {
	public := s.cfg.Mode == ssrf.Public
	if s.cfg.AuthMode == AuthNone {
		return &principal{actor: actorAnonymous, scopes: AllScopes}, true
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		tok, found := strings.CutPrefix(auth, "Bearer ")
		key := rateKey(s.clientIP(r))
		if blocked, _ := s.login.blocked(key); blocked {
			return nil, false // too many failures from this client: the token is not even checked (L1)
		}
		var p *principal
		if found && tok != "" {
			p = s.tokenPrincipal(r.Context(), tok, isAdminPath(r.URL.Path))
		}
		if p == nil {
			s.bearerFailed(r, key)
			return nil, false
		}
		p.bearer = true
		return p, true
	}
	if s.cfg.AuthMode == AuthProxy && s.fromTrustedProxy(r) && (!public || proxyRoute(r.URL.Path)) {
		vals := r.Header.Values(s.cfg.ProxyUserHeader)
		if len(vals) > 1 || (len(vals) == 1 && strings.Contains(vals[0], ",")) {
			return nil, false // several values: a proxy that appends would let the client's win (L6)
		}
		if u := r.Header.Get(s.cfg.ProxyUserHeader); u != "" {
			if !validUser(u) {
				return nil, false
			}
			sc := []string{scopeRead, scopeScan}
			if slices.Contains(s.cfg.ProxyAdmins, u) {
				sc = AllScopes
			}
			return &principal{actor: "proxy:" + u, scopes: sc}, true
		}
	}
	if s.cfg.AuthMode == AuthToken {
		if c, err := r.Cookie(sessionCookieName(r, s.cfg.TrustedProxies)); err == nil && c.Value != "" && len(c.Value) <= 128 {
			sess, err := s.db.SessionByHash(r.Context(), hashOf(c.Value))
			if err == nil {
				return &principal{actor: sess.Actor, scopes: sess.Scopes, session: sess}, true
			}
			if !errors.Is(err, store.ErrNotFound) {
				s.log.Error("session lookup", "err", err)
			}
			clearSessionCookie(w, r, s.cfg.TrustedProxies) // unknown or expired: drop it
		}
	}
	if public {
		return &principal{actor: actorAnonymous, scopes: []string{scopeRead, scopeScan}}, true
	}
	return nil, true
}

// proxyRoute: in public proxy mode the user header counts only here (G19).
func proxyRoute(path string) bool {
	return path == "/logout" || path == "/admin" || strings.HasPrefix(path, "/admin/")
}

func (s *Server) fromTrustedProxy(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && inPrefixes(ap.Addr().WithZone("").Unmap(), s.cfg.TrustedProxies)
}

// isAdminPath: /admin and /admin/*, after cleaning, where the bootstrap admin token is accepted as
// a Bearer token (D-101, whole-server review L1).
func isAdminPath(p string) bool {
	c := path.Clean("/" + p)
	return c == "/admin" || strings.HasPrefix(c, "/admin/")
}

// bearerFailed counts a wrong Bearer token in the client's login bucket (G12: the same limit as
// the login form) and audits it at most once a minute per client (D-101, review L1).
func (s *Server) bearerFailed(r *http.Request, key string) {
	s.login.allow(key)
	k := "bearer " + key
	s.auditMu.Lock()
	last, seen := s.lastLimit[k]
	log := !seen || s.now().Sub(last) >= time.Minute
	if log {
		s.lastLimit[k] = s.now()
	}
	s.auditMu.Unlock()
	if log {
		s.audit(r, actorAnonymous, "auth.bearer_failed", "")
	}
}

// tokenPrincipal checks a token: the bootstrap admin token (constant time; only where admin is
// true: /admin paths and the login form), else a stored, unrevoked token looked up by its hash.
func (s *Server) tokenPrincipal(ctx context.Context, tok string, admin bool) *principal {
	if len(tok) > 512 {
		return nil
	}
	if admin && s.cfg.AuthMode == AuthToken && s.cfg.AdminTokenMatches(tok) {
		return &principal{actor: actorAdmin, scopes: AllScopes}
	}
	t, err := s.db.TokenByHash(ctx, hashOf(tok))
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("token lookup", "err", err)
		}
		return nil
	}
	if subtle.ConstantTimeCompare(t.Hash, hashOf(tok)) != 1 || !t.RevokedAt.IsZero() {
		return nil
	}
	now := s.now()
	if now.Sub(t.LastUsedAt) >= time.Minute {
		if err := s.db.TouchToken(ctx, t.ID, now); err != nil {
			s.log.Error("token touch", "err", err)
		}
	}
	return &principal{actor: "token:" + t.Name, scopes: t.Scopes, token: t}
}

// requireScope lets the request through when its principal has the scope. Without a principal,
// pages redirect to the login page (token mode) and the API answers 401.
func (s *Server) requireScope(scope string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principalFrom(r)
		switch {
		case p.has(scope):
			h(w, r)
		case (p == nil || p.actor == actorAnonymous) && s.cfg.AuthMode == AuthToken && !strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodGet:
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		case p == nil || (p.actor == actorAnonymous && s.cfg.AuthMode != AuthNone):
			w.Header().Set("WWW-Authenticate", `Bearer realm="QuantumSSL"`)
			s.fail(w, r, http.StatusUnauthorized, "Log in to continue.")
		default:
			s.fail(w, r, http.StatusForbidden, "You do not have access to this page.")
		}
	}
}

// adminAllowed applies QUANTUMSSL_ADMIN_CIDRS to the client address (G18).
func (s *Server) adminAllowed(r *http.Request) bool {
	return len(s.cfg.AdminCIDRs) == 0 || inPrefixes(s.clientIP(r), s.cfg.AdminCIDRs)
}

// adminGate answers 404 outside QUANTUMSSL_ADMIN_CIDRS (G18): for /admin and /admin/* in both modes,
// and for /login and /logout in public mode. It wraps everything that can answer before the
// routes (authentication, the cross-origin check), so a client outside the ranges gets the same
// 404 whatever it sends: no 401 for a bad token, no 403 for a cross-site request, no redirect to
// /login. The path is cleaned first, as the router does.
func (s *Server) adminGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.gated(r.URL.Path) && !s.adminAllowed(r) {
			s.notFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) gated(p string) bool {
	if len(s.cfg.AdminCIDRs) == 0 {
		return false
	}
	c := path.Clean("/" + p)
	if c == "/admin" || strings.HasPrefix(c, "/admin/") {
		return true
	}
	return s.cfg.Mode == ssrf.Public && (c == "/login" || c == "/logout")
}

// Session cookie (A3, plan §8).
func sessionCookieName(r *http.Request, trusted []netip.Prefix) string {
	if isHTTPS(r, trusted) {
		return "__Host-quantumssl_session"
	}
	return "quantumssl_session"
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, trusted []netip.Prefix, value string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName(r, trusted), Value: value, Path: "/", HttpOnly: true, // #nosec G124 -- Secure whenever the request is HTTPS (plan §8, G10)
		Secure: isHTTPS(r, trusted), SameSite: http.SameSiteStrictMode})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request, trusted []netip.Prefix) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName(r, trusted), Value: "", Path: "/", HttpOnly: true, // #nosec G124 -- Secure whenever the request is HTTPS (plan §8, G10)
		Secure: isHTTPS(r, trusted), SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AuthMode != AuthToken {
		s.notFound(w, r)
		return
	}
	s.render(w, r, http.StatusOK, "login", pageData{Title: "Log in", PlainHTTP: !isHTTPS(r, s.cfg.TrustedProxies)})
}

// loginSubmit exchanges a token for a session (plan §6): rate-limited per client IP, CSRF by the
// signed cookie (G25), a new session ID every time (rotation), and every failure audited without
// the submitted value.
func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AuthMode != AuthToken {
		s.notFound(w, r)
		return
	}
	if !s.allowRate(w, r, s.login, "login", rateKey(s.clientIP(r))) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "The form could not be read.")
		return
	}
	if !s.checkCSRF(r) { // the signed cookie (G25), or the session's token when already logged in
		s.render(w, r, http.StatusForbidden, "login", pageData{Title: "Log in", Message: formExpired,
			PlainHTTP: !isHTTPS(r, s.cfg.TrustedProxies)})
		return
	}
	p := s.tokenPrincipal(r.Context(), r.PostForm.Get("token"), true)
	if p == nil {
		s.audit(r, actorAnonymous, "login.failed", "")
		s.render(w, r, http.StatusUnauthorized, "login", pageData{Title: "Log in",
			Errors: []fieldError{{ID: "token", Msg: "The token is not valid."}}, PlainHTTP: !isHTTPS(r, s.cfg.TrustedProxies)})
		return
	}
	if old := principalFrom(r); old != nil && old.session != nil {
		_ = s.db.DeleteSession(r.Context(), old.session.IDHash)
	}
	id := s.randomValue()
	sess := &store.Session{IDHash: hashOf(id), Actor: p.actor, Scopes: p.scopes, CSRF: s.randomValue(),
		CreatedAt: s.now(), ExpiresAt: s.now().Add(SessionLifetime)}
	if p.token != nil {
		sess.TokenID = p.token.ID
	}
	if err := s.db.CreateSession(r.Context(), sess); err != nil {
		s.log.Error("create session", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The session could not be created.")
		return
	}
	setSessionCookie(w, r, s.cfg.TrustedProxies, id)
	s.audit(r, p.actor, "login.ok", "")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "The form could not be read.")
		return
	}
	if !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	if p != nil && p.session != nil {
		if err := s.db.DeleteSession(r.Context(), p.session.IDHash); err != nil {
			s.log.Error("delete session", "err", err)
		}
		s.audit(r, p.actor, "logout", "")
	}
	clearSessionCookie(w, r, s.cfg.TrustedProxies)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// randomValue is 32 random bytes, base64url (session IDs, synchronizer CSRF tokens).
func (s *Server) randomValue() string {
	b := make([]byte, 32)
	if _, err := io.ReadFull(s.rand, b); err != nil {
		panic(errors.Join(errors.New("server: random source failed"), err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
