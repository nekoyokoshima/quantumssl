package server

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loginPost(ts *testServer, field string, cookies []*http.Cookie, extra map[string]string) *http.Response {
	return ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {testAdminToken}},
		cookies: cookies, headers: extra})
}

// G25: the signed, identity-free CSRF cookie (plan §7 1a).
func TestCSRFCookie(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	field, cookies := ts.formCSRF("/login", req{})
	c := cookies[0]
	assert.Equal(t, "quantumssl_csrf", c.Name)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, c.SameSite)
	assert.Equal(t, "/", c.Path)
	assert.Empty(t, c.Domain)
	assert.Equal(t, 7200, c.MaxAge)
	assert.False(t, c.Secure)
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	require.NoError(t, err)
	assert.Len(t, raw, csrfRawLen, "version, time, nonce, MAC: no identity")

	tampered := *c
	raw[5] ^= 1
	tampered.Value = base64.RawURLEncoding.EncodeToString(raw)
	field2, _ := ts.formCSRF("/login", req{})
	other := newTestServer(t)
	_, otherCookies := other.formCSRF("/login", req{})

	refused := []struct {
		name    string
		field   string
		cookies []*http.Cookie
		headers map[string]string
	}{
		{"no cookie", field, nil, nil},
		{"no field", "", cookies, nil},
		{"tampered cookie", field, []*http.Cookie{&tampered}, nil},
		{"field from another cookie", field2, cookies, nil},
		{"cookie from another server key", field, otherCookies, nil},
		{"garbage cookie", field, []*http.Cookie{{Name: "quantumssl_csrf", Value: "!!"}}, nil},
		{"cross-site", field, cookies, map[string]string{"Sec-Fetch-Site": "cross-site"}},
	}
	for _, r := range refused {
		resp := loginPost(ts, r.field, r.cookies, r.headers)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, r.name)
	}
	assert.Equal(t, 0, ts.count("sessions"))

	// Expired after 2 h (the server checks the age inside the value, not only Max-Age).
	ts.clock.advance(2 * time.Hour)
	resp := loginPost(ts, field, cookies, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, body(t, resp), formExpired)
	// A fresh form works.
	field, cookies = ts.formCSRF("/login", req{})
	assert.Equal(t, http.StatusSeeOther, loginPost(ts, field, cookies, nil).StatusCode)
	// Same-origin fetch metadata is fine.
	field, cookies = ts.formCSRF("/login", req{})
	assert.Equal(t, http.StatusSeeOther, loginPost(ts, field, cookies, map[string]string{"Sec-Fetch-Site": "same-origin"}).StatusCode)
}

// Renewal: the cookie is kept while more than 30 minutes are left, then replaced.
func TestCSRFCookie_Renewal(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	field, cookies := ts.formCSRF("/login", req{})
	ts.clock.advance(89 * time.Minute)
	resp := ts.do(req{path: "/login", cookies: cookies})
	assert.Nil(t, cookieNamed(resp, "quantumssl_csrf"), "91 minutes left: no new cookie")
	assert.Contains(t, body(t, resp), field, "same field")
	ts.clock.advance(2 * time.Minute)
	resp = ts.do(req{path: "/login", cookies: cookies})
	nc := cookieNamed(resp, "quantumssl_csrf")
	require.NotNil(t, nc, "under 30 minutes left: renewed")
	assert.NotEqual(t, cookies[0].Value, nc.Value)
	newField := csrfFieldRE.FindStringSubmatch(body(t, resp))[1]
	assert.Equal(t, http.StatusSeeOther, loginPost(ts, newField, []*http.Cookie{nc}, nil).StatusCode)
}
