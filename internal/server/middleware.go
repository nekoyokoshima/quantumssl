package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

var stderr = os.Stderr

// Content-Security-Policy and the other headers every response gets (plan §9).
// font-src 'self' is for the self-hosted Plex fonts (plan 3c §2, G48); manifest-src 'self' for
// /static/site.webmanifest, which default-src 'none' blocked since D-102 (owner's first-look
// review, 6 December 2026).
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; manifest-src 'self'; connect-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		h.Set("Cache-Control", "no-store") // static assets override it
		if !s.public() || (!indexable[r.URL.Path] && !strings.HasPrefix(r.URL.Path, "/static/")) {
			h.Set("X-Robots-Tag", "noindex")
		}
		if isHTTPS(r, s.cfg.TrustedProxies) {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter records the status for the access log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog logs one line per request (plan §10): request ID (also sent as X-Request-Id),
// method, route pattern (never the query or body), status, duration and actor. No client address,
// not even a truncated one: this log is limited by size and not by time, so nothing in it may have
// a retention period (D-143). Addresses are in the audit log only.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		id := s.newID(8)
		w.Header().Set("X-Request-Id", id)
		sw := &statusWriter{ResponseWriter: w}
		ri := &reqInfo{}
		next.ServeHTTP(sw, r.WithContext(withInfo(r.Context(), ri)))
		actor := "-" // not authenticated (or refused before authentication)
		if ri.p != nil {
			actor = ri.p.actor
		}
		pattern := ri.pattern
		if pattern == "" {
			pattern = "(unmatched)"
		}
		s.log.Info("request", "id", id, "method", r.Method, "route", pattern, "status", sw.status,
			"duration_ms", s.now().Sub(start).Milliseconds(), "actor", actor)
	})
}

// logIP is the client address as audited (§9.7, §10): truncated for anonymous
// visitors, full for authenticated actors.
func (s *Server) logIP(r *http.Request, actor string) string {
	a := s.clientIP(r)
	if actor == actorAnonymous || actor == "-" {
		return truncatedIP(a)
	}
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// writeCtx is the context for what a request stores: it goes on when the client hangs up (review 8). A
// write that is cancelled at the wrong moment can be stored and still report an error, and then
// what belongs to it is missing: the job of a scan (R8-M1) or its audit entry (R8-L1).
func writeCtx(r *http.Request) context.Context { return context.WithoutCancel(r.Context()) }

// audit writes an audit entry (plan §10). detail never holds a secret or user content.
func (s *Server) audit(r *http.Request, actor, action, detail string) {
	if err := s.db.Audit(writeCtx(r), store.AuditEntry{At: s.now(), Actor: actor, ClientIP: s.logIP(r, actor),
		Action: action, Detail: detail}); err != nil {
		s.log.Error("audit", "action", action, "err", err)
	}
}

// allowRate takes a token from l for key. Over the limit it answers 429 with Retry-After and
// writes at most one ratelimit.exceeded entry per limit and key per minute.
func (s *Server) allowRate(w http.ResponseWriter, r *http.Request, l *limiter, name, key string) bool {
	ok, wait := l.allow(key)
	if ok {
		return true
	}
	actor := actorAnonymous
	if p := principalFrom(r); p != nil {
		actor = p.actor
	}
	k := name + " " + key
	s.auditMu.Lock()
	last, seen := s.lastLimit[k]
	log := !seen || s.now().Sub(last) >= time.Minute
	if log {
		s.lastLimit[k] = s.now()
	}
	s.auditMu.Unlock()
	if log {
		s.audit(r, actor, "ratelimit.exceeded", name)
	}
	w.Header().Set("Retry-After", retryAfter(wait))
	s.fail(w, r, http.StatusTooManyRequests, "Too many requests; try again later.")
	return false
}

// allowSubmit applies the scan and upload limits (plan §12): anonymous visitors in public mode
// by IP with the public buckets; authenticated users per user and per IP. kind is "scan" or
// "upload".
func (s *Server) allowSubmit(w http.ResponseWriter, r *http.Request, kind string) bool {
	p := principalFrom(r)
	ipKey := rateKey(s.clientIP(r))
	if p == nil || p.actor == actorAnonymous {
		if s.cfg.Mode == ssrf.Public {
			l, l48 := s.pubScan, s.pubScan48
			if kind == "upload" {
				l, l48 = s.pubUpload, s.pubUpload48
			}
			return s.allowRate(w, r, l48, "public."+kind+"48", rateKey48(s.clientIP(r))) && s.allowRate(w, r, l, "public."+kind, ipKey)
		}
		return s.allowRate(w, r, s.ip, "ip", ipKey) // none mode
	}
	return s.allowRate(w, r, s.user, "user", p.actor) && s.allowRate(w, r, s.ip, "ip", ipKey)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// hostCheck answers 421 to a request whose Host is not one the portal serves (D-101, whole-server
// review M3): a page that rebinds its own name to the portal's address is then never same-origin
// with it. The names are QUANTUMSSL_PUBLIC_HOSTNAME, plus the loopback names in none mode. With no
// names (internal token or proxy mode without the setting) every Host is accepted, with a startup
// warning. /healthz and /readyz from a loopback peer are exempt (container health checks).
func (s *Server) hostCheck(next http.Handler) http.Handler {
	allowed := append([]string(nil), s.cfg.PublicHostnames...)
	if s.cfg.AuthMode == AuthNone {
		allowed = append(allowed, "localhost", "127.0.0.1", "::1")
	}
	if len(allowed) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains(allowed, requestHost(r)) {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && ap.Addr().Unmap().IsLoopback() {
				next.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, "This host name is not served here.", http.StatusMisdirectedRequest)
	})
}

// requestHost is the Host header without the port, lowercased, without brackets or a trailing
// dot.
func requestHost(r *http.Request) string {
	h := r.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return strings.TrimSuffix(strings.ToLower(h), ".")
}
