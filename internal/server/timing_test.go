//go:build !race

package server

// Timing test of the upload path (review 5). It has a fixed wall-clock limit, so it is left out of
// race builds (see internal/certs/timing_test.go).

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// R5-H1 (portal path): readUploadAs runs certs.ContainsPrivateKey on every part as it is read,
// before the CSRF check, outside the upload semaphore and its 5 s budget. An anonymous visitor in
// public mode sent one 1 MiB file of PEM markers, without a CSRF cookie, and the request cost about
// 36 s of CPU before the 403 (measured). The same bytes with a valid CSRF field cost the same again
// inside gradeUpload, whose goroutine kept its upload slot after the 5 s answer.
func TestReview5_AnonymousUploadCostsSecondsOfCPU(t *testing.T) {
	const limit = 2 * time.Second
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	unit := "\n-----BEGIN X-----\n-----END Y-----\n"
	data := bytes.Repeat([]byte(unit), (1<<20)/len(unit))
	b, ct := multipartBody(t, mpPart{name: "file", filename: "c.pem", data: data})
	done := make(chan int, 1)
	go func() {
		resp := ts.do(req{method: http.MethodPost, path: "/certs", rawBody: b, headers: map[string]string{"Content-Type": ct}})
		done <- resp.StatusCode
	}()
	select {
	case code := <-done:
		assert.Equal(t, http.StatusForbidden, code, "no CSRF cookie: the form has expired")
	case <-time.After(limit):
		t.Fatalf("an anonymous upload without a CSRF cookie was still being read after %v", limit)
	}
}
