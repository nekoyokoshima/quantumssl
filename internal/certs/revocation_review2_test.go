package certs_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

// SSRF review 2 (2026-12-05).

// Property: URLs whose host cannot be dialed safely by any client are skipped before a request
// is built, and every skipped URL is reported as a class, never with its text.
func TestReview2_RevocationSkipsBeforeRequest(t *testing.T) {
	t.Parallel()
	urls := []string{"http://u@ocsp.example/", "http://:@ocsp.example/", "https://%75@ocsp.example/"}
	rt := &recordTransport{}
	a := newPKIURLs(t, urls[:2], urls[2:]).assess(t, &http.Client{Transport: rt})
	assert.Zero(t, rt.count(), "%v", rt.reqs)
	assert.NotContains(t, a.Revocation.Detail, "ocsp.example")
}

// Finding I1: revocationURL checks u.Host, not u.Hostname(). "http://:80/x" has the host ":80"
// and an empty hostname; the CLI's client (no guard) dials ":80", which Go treats as the local
// system, so a scanned server's certificate makes the CLI fetch from the operator's own machine.
// The portal's guard refuses it (CheckURL), but certs promises "absolute http(s) with a host"
// for both (plan §11 A5).
func TestReview2_I1_EmptyHostnameIsSkipped(t *testing.T) {
	t.Parallel()
	rt := &recordTransport{}
	a := newPKI(t, "http://:80/ocsp", "https://:443/c.crl").assess(t, &http.Client{Transport: rt})
	assert.Zero(t, rt.count(), "%v", rt.reqs)
	assert.Contains(t, a.Revocation.Detail, "skipped non-HTTP URL")
}
