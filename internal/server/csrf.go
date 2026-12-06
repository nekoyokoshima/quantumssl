package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/netip"
	"time"
)

// formExpired is shown when a form's CSRF check fails (plan §7 1a).
const formExpired = "The form expired; submit it again."

// Signed CSRF cookie (plan §7 1a, G25): identity-free, so anonymous visitors create no
// server-side state.
const (
	csrfVersion  = 1
	csrfMaxAge   = 2 * time.Hour
	csrfRenewal  = 30 * time.Minute
	csrfNonceLen = 16
	csrfRawLen   = 1 + 8 + csrfNonceLen + sha256.Size
)

func csrfCookieName(r *http.Request, trusted []netip.Prefix) string {
	if isHTTPS(r, trusted) {
		return "__Host-quantumssl_csrf"
	}
	return "quantumssl_csrf"
}

func (s *Server) mac(parts ...[]byte) []byte {
	m := hmac.New(sha256.New, s.csrfKey)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// newCSRFCookie returns a cookie value: version | issued (Unix seconds) | nonce | HMAC.
func (s *Server) newCSRFCookie() (string, []byte) {
	raw := make([]byte, 0, csrfRawLen)
	raw = append(raw, csrfVersion)
	raw = binary.BigEndian.AppendUint64(raw, uint64(s.now().Unix())) // #nosec G115 -- the clock is after 1970
	nonce := make([]byte, csrfNonceLen)
	if _, err := io.ReadFull(s.rand, nonce); err != nil {
		panic(err)
	}
	raw = append(raw, nonce...)
	raw = append(raw, s.mac(raw)...)
	return base64.RawURLEncoding.EncodeToString(raw), nonce
}

// parseCSRFCookie checks the MAC and the age, and returns the nonce and issue time.
func (s *Server) parseCSRFCookie(v string) ([]byte, time.Time, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(raw) != csrfRawLen || raw[0] != csrfVersion {
		return nil, time.Time{}, false
	}
	body, sum := raw[:csrfRawLen-sha256.Size], raw[csrfRawLen-sha256.Size:]
	if !hmac.Equal(sum, s.mac(body)) {
		return nil, time.Time{}, false
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(body[1:9])), 0) // #nosec G115 -- MAC-checked value we wrote
	age := s.now().Sub(issued)
	if age < 0 || age >= csrfMaxAge {
		return nil, time.Time{}, false
	}
	return body[9:], issued, true
}

// csrfField is the form field value bound to a cookie nonce.
func (s *Server) csrfField(nonce []byte) string {
	return base64.RawURLEncoding.EncodeToString(s.mac([]byte("form"), nonce))
}

// formToken is the CSRF value for the forms of a page: the session's synchronizer token for a
// logged-in user, else the field for the signed cookie, which is issued or renewed when missing
// or with less than 30 minutes left.
func (s *Server) formToken(w http.ResponseWriter, r *http.Request) string {
	if p := principalFrom(r); p != nil && p.session != nil {
		return p.session.CSRF
	}
	name := csrfCookieName(r, s.cfg.TrustedProxies)
	if c, err := r.Cookie(name); err == nil {
		if nonce, issued, ok := s.parseCSRFCookie(c.Value); ok && s.now().Sub(issued) < csrfMaxAge-csrfRenewal {
			return s.csrfField(nonce)
		}
	}
	v, nonce := s.newCSRFCookie()
	https := isHTTPS(r, s.cfg.TrustedProxies)
	http.SetCookie(w, &http.Cookie{Name: name, Value: v, Path: "/", HttpOnly: true, Secure: https, // #nosec G124 -- Secure whenever the request is HTTPS (plan §8, G10)
		SameSite: http.SameSiteStrictMode, MaxAge: int(csrfMaxAge.Seconds())})
	return s.csrfField(nonce)
}

// checkCookieCSRF checks the form field against the signed cookie, in constant time.
func (s *Server) checkCookieCSRF(r *http.Request) bool {
	c, err := r.Cookie(csrfCookieName(r, s.cfg.TrustedProxies))
	if err != nil {
		return false
	}
	nonce, _, ok := s.parseCSRFCookie(c.Value)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(s.csrfField(nonce))) == 1
}

// checkCSRF is the check for an unsafe form request (plan §7): no CSRF token for Bearer
// requests (no cookie auth), the session's synchronizer token for a session, else the signed
// cookie. The form must already be parsed.
func (s *Server) checkCSRF(r *http.Request) bool {
	p := principalFrom(r)
	switch {
	case p != nil && p.bearer:
		return true
	case p != nil && p.session != nil:
		got := r.PostForm.Get("csrf")
		return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(p.session.CSRF)) == 1
	}
	return s.checkCookieCSRF(r)
}
