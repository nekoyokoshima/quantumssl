package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

const fuzzBoundary = "fuzzboundary"

// FuzzUpload (plan §15): random file bytes, and random whole multipart bodies, through the upload
// handler. It must never panic or answer 5xx (other than the timeout's 503), and whenever any
// part holds a private key the answer is 422 and nothing is stored.
func FuzzUpload(f *testing.F) {
	set := testkeys.New(f)
	for _, k := range set.Keys(f) {
		f.Add(k.Data, false)
	}
	for _, c := range set.Certificates() {
		f.Add(c.Data, false)
	}
	for _, n := range []string{"mldsa87.pem", "p384.pem", "rsa3072.pem"} {
		if b, err := os.ReadFile(filepath.Join("..", "certs", "testdata", "certs", n)); err == nil {
			f.Add(b, false)
		}
	}
	f.Add([]byte("--"+fuzzBoundary+"\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\nx\r\n--"+fuzzBoundary+"--\r\n"), true)
	f.Add([]byte("--"+fuzzBoundary+"\r\nContent-Disposition: form-data; name=\"save\"\r\n\r\ntrue\r\n--"+fuzzBoundary+"--\r\n"), true)

	cfg, _, err := LoadConfig([]string{"QUANTUMSSL_ADMIN_TOKEN=" + testAdminToken, "QUANTUMSSL_ALLOWED_TARGETS=example.com"}, Overrides{})
	if err != nil {
		f.Fatal(err)
	}
	db, err := store.Open(context.Background(), f.TempDir(), store.Options{})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = db.Close() })
	s, err := New(cfg, db, Options{Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Trust: func(to *certs.TrustOptions) { to.System = false }})
	if err != nil {
		f.Fatal(err)
	}
	if err := db.CreateToken(context.Background(), &store.Token{ID: store.NewID(), Name: "ops", Hash: hashOf(testOpsToken),
		Scopes: AllScopes, CreatedBy: "test", CreatedAt: time.Now()}); err != nil {
		f.Fatal(err)
	}
	big := Rate{Per: 1 << 30, Period: time.Hour, Burst: 1 << 30}
	s.user, s.ip = newLimiter(big, time.Now), newLimiter(big, time.Now)
	h := s.Handler()

	f.Fuzz(func(t *testing.T, data []byte, raw bool) {
		body := data
		if !raw {
			var b bytes.Buffer
			mw := multipart.NewWriter(&b)
			_ = mw.SetBoundary(fuzzBoundary)
			w, _ := mw.CreateFormFile("file", "f")
			_, _ = w.Write(data)
			fw, _ := mw.CreateFormField("save")
			_, _ = fw.Write([]byte("true"))
			_ = mw.Close()
			body = b.Bytes()
		}
		key := anyPartHasKey(body)
		before := countRows(t, db)
		r := httptest.NewRequest(http.MethodPost, "/api/v1/certs", bytes.NewReader(body))
		r.Header.Set("Content-Type", "multipart/form-data; boundary="+fuzzBoundary)
		r.Header.Set("Authorization", "Bearer "+testOpsToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code >= 500 && w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		if key {
			if w.Code != http.StatusUnprocessableEntity && w.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("a part holds a private key, but the status is %d", w.Code)
			}
			if after := countRows(t, db); after != before {
				t.Fatalf("a private-key upload stored something (%d -> %d rows)", before, after)
			}
		}
	})
}

// anyPartHasKey reads the body like the handler (MultipartReader, size caps) and reports whether
// any complete part holds a private key. A body over the cap gives 413 before the check.
func anyPartHasKey(body []byte) bool {
	if len(body) > certs.PortalMaxBytes+maxEnvelope {
		return false
	}
	mr := multipart.NewReader(bytes.NewReader(body), fuzzBoundary)
	for {
		p, err := mr.NextPart()
		if err != nil {
			return false // malformed or done: the handler answers 400 before or without keys found
		}
		data, err := io.ReadAll(io.LimitReader(p, certs.PortalMaxBytes+1))
		if certs.ContainsPrivateKey(data) {
			return true // checked before the read error, as the handler does
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return false
		}
	}
}

func countRows(t *testing.T, db *store.DB) int {
	t.Helper()
	es, err := db.RecentScans(context.Background(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}
