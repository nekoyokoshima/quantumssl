package server

import (
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// fieldErrorShown checks one field error (plan 3c §7): the control is marked invalid and points
// at the message, the message is next to it as text, and the summary links to the control.
func fieldErrorShown(t *testing.T, name, page, id, msg string) {
	t.Helper()
	ctl := regexp.MustCompile(`<(?:input|select|fieldset)\b[^>]*\bid="` + regexp.QuoteMeta(id) + `"[^>]*>`).FindString(page)
	if assert.NotEmpty(t, ctl, "%s: control #%s", name, id) {
		assert.Contains(t, ctl, `aria-invalid="true"`, name)
		assert.Regexp(t, `aria-describedby="`+regexp.QuoteMeta(id)+`-error\b`, ctl, name)
	}
	m := template.HTMLEscapeString(msg)
	assert.Contains(t, page, `<p id="`+id+`-error" class="field-error">`+m+`</p>`, name)
	assert.Contains(t, page, `<li><a href="#`+id+`">`+m+`</a></li>`, "%s: the summary links to the field", name)
	assert.Contains(t, page, `<div class="notice notice-error" role="alert">`, name)
	checkPage(t, name, page)
}

// Plan 3c §7 (G58): every form shows its refusals next to the field, with the status code it
// had before, the typed values kept and escaped, and never a file or a token.
func TestFormErrors(t *testing.T) {
	t.Parallel()
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	post := func(form url.Values) (*http.Response, string) {
		field, cookies := pub.formCSRF("/", req{})
		form.Set("csrf", field)
		resp := pub.do(req{method: http.MethodPost, path: "/scans", form: form, cookies: cookies})
		return resp, body(t, resp)
	}
	hostile := "a\"<b>\u202e"
	for _, c := range []struct {
		name   string
		form   url.Values
		status int
		id     string
	}{
		{"host syntax", url.Values{"host": {"bad host"}}, http.StatusUnprocessableEntity, "host"},
		{"hostile host", url.Values{"host": {hostile}}, http.StatusUnprocessableEntity, "host"},
		{"address in public mode", url.Values{"host": {"8.8.8.8"}}, http.StatusUnprocessableEntity, "host"},
		{"port not a number", url.Values{"host": {"www.example.com"}, "port": {"abc"}}, http.StatusBadRequest, "port"},
		{"port out of range", url.Values{"host": {"www.example.com"}, "port": {"99999"}}, http.StatusBadRequest, "port"},
		{"sni address", url.Values{"host": {"www.example.com"}, "sni": {"8.8.8.8"}}, http.StatusBadRequest, "sni"},
		{"profile", url.Values{"host": {"www.example.com"}, "profile": {"x"}}, http.StatusBadRequest, "profile"},
	} {
		resp, page := post(c.form)
		require.Equal(t, c.status, resp.StatusCode, c.name)
		msg := regexp.MustCompile(`<p id="` + c.id + `-error" class="field-error">([^<]*)</p>`).FindStringSubmatch(page)
		require.NotNil(t, msg, "%s: %s", c.name, page[:min(len(page), 200)])
		fieldErrorShown(t, c.name, page, c.id, htmlUnescape(msg[1]))
		if h := c.form.Get("host"); h != "" {
			assert.Contains(t, page, `value="`+template.HTMLEscapeString(h)+`"`, "%s: the host is kept, escaped", c.name)
		}
	}
	_, page := post(url.Values{"host": {hostile}})
	assert.NotContains(t, page, "<b>", "the typed value is escaped")
	_, page = post(url.Values{"host": {"www.example.com"}, "sni": {"8.8.8.8"}})
	assert.Contains(t, page, `<details class="disclosure" open>`, "More options opens for its own fields")
	assert.Contains(t, page, `value="8.8.8.8"`)
	resp, page := post(url.Values{"host": {"www.example.com"}, "starttls": {"nope"}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.NotContains(t, page, `href="#starttls"`, "public mode has no STARTTLS field (D-143), so no link to one")
	in := newTestServer(t, "QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "127.0.0.1:8080", "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	field, cookies := in.formCSRF("/", req{})
	resp = in.do(req{method: http.MethodPost, path: "/scans", cookies: cookies, form: url.Values{"csrf": {field}, "host": {"www.example.com"}, "starttls": {"nope"}}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "starttls", body(t, resp), "starttls", "STARTTLS must be one of smtp, imap, pop3, ftp, ldap or postgres.")
	_, page = post(url.Values{"host": {"bad host"}, "profile": {"cnsa2"}, "donotkeep": {"on"}})
	assert.Contains(t, page, `value="cnsa2" checked>`, "the profile is kept")
	assert.Contains(t, page, `name="donotkeep" value="on" aria-describedby="donotkeep-help" checked>`)

	// The compact header form posts to the same handler: its errors show on the home form.
	resp, page = post(url.Values{"host": {"bad host"}})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Contains(t, page, `<form class="card scan-form" method="post" action="/scans">`)

	// Lookup.
	resp = pub.do(req{path: "/lookup?host=bad+host"})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	page = body(t, resp)
	fieldErrorShown(t, "lookup host", page, "lhost", htmlUnescape(regexp.MustCompile(`<p id="lhost-error" class="field-error">([^<]*)</p>`).FindStringSubmatch(page)[1]))
	assert.Contains(t, page, `value="bad host"`)
	resp = pub.do(req{path: "/lookup?host=www.example.com&port=0"})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "lookup port", body(t, resp), "lport", "The port must be from 1 to 65535.")

	// Upload: file, host name and profile; the file and a key are never echoed.
	set := testkeys.New(t)
	resp = pub.formUpload(mpPart{name: "hostname", data: []byte("www.example.com")})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	page = body(t, resp)
	fieldErrorShown(t, "upload without a file", page, "file", "Choose a certificate file.")
	assert.Contains(t, page, `id="hostname" name="hostname" class="mono" maxlength="253" autocomplete="off" spellcheck="false" value="www.example.com"`)
	keys := set.Keys(t)
	resp = pub.formUpload(mpPart{name: "file", filename: "k.pem", data: keys[0].Data})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	page = body(t, resp)
	fieldErrorShown(t, "upload with a key", page, "file", msgPrivateKey)
	assert.NotContains(t, page, "PRIVATE KEY")
	assert.NotContains(t, page, "k.pem")
	resp = pub.formUpload(mpPart{name: "file", filename: "c.der", data: set.CertDER}, mpPart{name: "hostname", data: []byte("bad host")})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "upload host name", body(t, resp), "hostname", "The hostname is not valid.")
	resp = pub.formUpload(mpPart{name: "file", filename: "c.der", data: set.CertDER}, mpPart{name: "profile", data: []byte("x")})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "upload profile", body(t, resp), "uprofile", "The profile must be cnsa2 or nist.")

	// Not about a field: the error page, as before.
	resp = pub.do(req{method: http.MethodPost, path: "/scans", form: url.Values{"csrf": {"forged"}, "host": {"www.example.com"}}})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.NotContains(t, body(t, resp), `class="field-error"`)
	// The API answers as before.
	api := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	resp = api.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: `{"host":"bad host"}`,
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + testOpsToken}})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
}

// Plan 3c §7: the administration forms show their refusals next to the field.
func TestFormErrors_Admin(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	sc := ts.login(testAdminToken)
	post := func(path string, form url.Values) (*http.Response, string) {
		field, _ := ts.formCSRF("/admin", req{cookies: []*http.Cookie{sc}})
		form.Set("csrf", field)
		resp := ts.do(req{method: http.MethodPost, path: path, form: form, cookies: []*http.Cookie{sc}})
		return resp, body(t, resp)
	}
	resp, page := post("/admin/settings", url.Values{"retention_days": {"abc"}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "retention", page, "retention-days", "The retention period must be from 1 to 3650 days.")
	assert.Contains(t, page, `value="abc"`)
	resp, page = post("/admin/tokens", url.Values{"name": {""}, "scope": {"read"}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "token name", page, "tname", "Give the token a name of at most 64 printable characters.")
	resp, page = post("/admin/tokens", url.Values{"name": {"ci <job>"}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "token scopes", page, "scopes", "Choose at least one scope.")
	assert.Contains(t, page, `value="ci &lt;job&gt;"`)
	assert.NotContains(t, page, "qssl_", "no token is shown")
	resp, page = post("/admin/optout", url.Values{"suffix": {"not a suffix"}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Regexp(t, `<p id="osuffix-error" class="field-error">The suffix is not valid: `, page)
	assert.Contains(t, page, `aria-describedby="osuffix-error osuffix-help"`)
	resp, page = post("/admin/optout", url.Values{"suffix": {"example.org"}, "note": {strings.Repeat("n", 201)}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "opt-out note", page, "onote", "The note must be at most 200 printable characters.")
	assert.Contains(t, page, `value="example.org"`)

	field, _ := ts.formCSRF("/admin", req{cookies: []*http.Cookie{sc}})
	body2, ct := multipartBody(t, mpPart{name: "csrf", data: []byte(field)}, mpPart{name: "file", filename: "a.pem", data: fixtureBytes(t, "roots.pem")})
	resp = ts.do(req{method: http.MethodPost, path: "/admin/anchors", rawBody: body2, cookies: []*http.Cookie{sc}, headers: map[string]string{"Content-Type": ct}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "anchor label", body(t, resp), "alabel", "Give the anchors a label of at most 64 characters.")
	_ = tlsprobe.StartTLSPorts
}

// The STARTTLS options are exactly the protocols the probe speaks.
func TestStartTLSOptions(t *testing.T) {
	t.Parallel()
	var got []string
	for _, o := range startTLSOptions {
		got = append(got, o.Value)
	}
	var want []string
	for k := range tlsprobe.StartTLSPorts {
		want = append(want, k)
	}
	assert.ElementsMatch(t, want, got)
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&#34;", `"`, "&#39;", "'", "&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(s)
}
