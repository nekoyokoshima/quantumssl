package certs

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
)

// Revocation fetch limits (docs/plans/phase-3a.md §11 A5, D-057, D-093). They apply to the CLI
// and the portal alike.
const (
	maxOCSPResponse = 1 << 20
	maxCRL          = 20 << 20
	// DefaultURLsPerCertificate is how many OCSP and CRL URLs are fetched for one certificate.
	DefaultURLsPerCertificate = 2
	// DefaultURLsPerScan is how many are fetched for one assessment, across every chain.
	DefaultURLsPerScan = 8
	// DefaultRevocationTotal bounds the time of every fetch of one assessment together.
	DefaultRevocationTotal = 20 * time.Second
)

// OneRevocationMessage is the revocation detail in public mode for every failure (G21): it must
// not reveal whether a CA host resolved, answered or was refused.
const OneRevocationMessage = "revocation status could not be determined"

// ErrNoRevocationClient is returned when revocation checks are requested without an HTTP
// client. There is no default client: the portal must pass its guarded client and the CLI its
// own, explicitly (review H1, D-093).
var ErrNoRevocationClient = errors.New("certs: revocation checks need an HTTP client")

// RevocationConfig configures the revocation checks of one assessment.
type RevocationConfig struct {
	// Client makes every request; required.
	Client *http.Client
	// PerCertificate, PerScan and Total default to the A5 limits.
	PerCertificate int
	PerScan        int
	Total          time.Duration
	// OneMessage replaces every failure detail with OneRevocationMessage (public mode, G21).
	OneMessage bool
	// Now is the clock of the time budget; it defaults to time.Now. It is not the assessment
	// clock (--as-of pins that one). Tests inject it (spec/TESTING.md §6).
	Now func() time.Time
}

// RevocationChecker runs the revocation checks of one assessment. It is shared by every chain
// of a TLS endpoint, so the per-scan URL budget and the total deadline cover all of them.
type RevocationChecker struct {
	cfg      RevocationConfig
	deadline time.Time

	mu       sync.Mutex
	fetched  int
	refusals []error
}

// NewRevocationChecker prepares the budget of one assessment. The total time runs from the first
// fetch (wall clock, not the assessment clock, which --as-of may pin), so it bounds the fetches
// and nothing else.
func NewRevocationChecker(c RevocationConfig) (*RevocationChecker, error) {
	if c.Client == nil {
		return nil, ErrNoRevocationClient
	}
	if c.PerCertificate <= 0 {
		c.PerCertificate = DefaultURLsPerCertificate
	}
	if c.PerScan <= 0 {
		c.PerScan = DefaultURLsPerScan
	}
	if c.Total <= 0 {
		c.Total = DefaultRevocationTotal
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &RevocationChecker{cfg: c}, nil
}

// Refusals are the fetches the client refused by policy (the portal's SSRF guard), for the
// audit log (plan §11: revocation.refused_ssrf). They are never shown to users.
func (rc *RevocationChecker) Refusals() []error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]error(nil), rc.refusals...)
}

// take reserves one fetch: it returns the time left in the budget (which starts at the first
// fetch) and why no fetch is allowed, or "".
func (rc *RevocationChecker) take() (time.Duration, string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	now := rc.cfg.Now()
	if rc.deadline.IsZero() {
		rc.deadline = now.Add(rc.cfg.Total)
	}
	left := rc.deadline.Sub(now)
	switch {
	case left <= 0:
		return 0, "time limit for revocation checks reached"
	case rc.fetched >= rc.cfg.PerScan:
		return 0, fmt.Sprintf("URL limit for this scan reached (%d)", rc.cfg.PerScan)
	}
	rc.fetched++
	return left, ""
}

func (rc *RevocationChecker) refused(err error) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.refusals = append(rc.refusals, err)
}

// revErr is a revocation failure with a fixed, user-safe class. The wrapped error is kept for
// tests and never shown.
type revErr struct {
	class string
	err   error
}

func (e *revErr) Error() string { return e.class }
func (e *revErr) Unwrap() error { return e.err }

func failf(class string, err error) error { return &revErr{class: class, err: err} }

// policyRefusal is implemented by the portal's SSRF guard errors (internal/server/ssrf).
type policyRefusal interface{ RefusedByPolicy() bool }

// reasonClass maps a fetch error to a fixed phrase without addresses, host names, ports or
// resolver details (A2, review M2).
func reasonClass(err error) string {
	var re *revErr
	var pr policyRefusal
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.As(err, &pr) && pr.RefusedByPolicy():
		return "refused by the address policy"
	case errors.As(err, &re):
		return re.class
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timed out"
	case errors.As(err, &dns):
		return "DNS lookup failed"
	}
	return "connection failed"
}

type revURL struct{ kind, raw string }

// check asks the leaf's OCSP responders, then its CRL distribution points, within the limits.
func (rc *RevocationChecker) check(ctx context.Context, now time.Time, a *Assessment) Revocation {
	rev := Revocation{Checked: true, Revoked: algo.Unknown}
	if rc == nil || rc.cfg.Client == nil {
		return Revocation{Revoked: algo.Unknown, Detail: "not checked: " + ErrNoRevocationClient.Error()}
	}
	if len(a.Chain) < 2 || a.Leaf.X509 == nil || a.Chain[1].X509 == nil {
		rev.Detail = "issuer certificate not available"
		return rev
	}
	issuer := a.Chain[1].X509
	var urls []revURL
	for _, u := range a.Leaf.X509.OCSPServer {
		urls = append(urls, revURL{"OCSP", u})
	}
	for _, u := range a.Leaf.X509.CRLDistributionPoints {
		urls = append(urls, revURL{"CRL", u})
	}
	if len(urls) == 0 {
		rev.Detail = "the certificate has no OCSP or CRL URL"
		return rev
	}
	var notes []string
	note := func(s string) {
		for _, n := range notes {
			if n == s {
				return
			}
		}
		notes = append(notes, s)
	}
	tried := 0
	for _, u := range urls {
		if why := revocationURL(u.raw); why != "" {
			note(u.kind + ": " + why)
			continue
		}
		if tried == rc.cfg.PerCertificate {
			note(fmt.Sprintf("further URLs not tried (at most %d per certificate)", rc.cfg.PerCertificate))
			break
		}
		left, stop := rc.take()
		if stop != "" {
			note(stop)
			break
		}
		tried++
		fctx, cancel := context.WithTimeout(ctx, left)
		var r Revocation
		var err error
		if u.kind == "OCSP" {
			r, err = ocspCheck(fctx, rc.cfg.Client, u.raw, a.Leaf.X509, issuer)
		} else {
			r, err = crlCheck(fctx, rc.cfg.Client, u.raw, a.Leaf.X509, issuer, now)
		}
		cancel()
		if err == nil {
			return r
		}
		var pr policyRefusal
		if errors.As(err, &pr) && pr.RefusedByPolicy() {
			rc.refused(err)
		}
		note(u.kind + ": " + reasonClass(err))
	}
	rev.Detail = strings.Join(notes, "; ")
	if rc.cfg.OneMessage {
		rev.Detail = OneRevocationMessage
	}
	return rev
}

// revocationURL returns why a URL from the certificate is skipped, or "": only absolute http(s)
// URLs with a host and without user information are fetched (review L5).
func revocationURL(raw string) string {
	u, err := url.Parse(raw)
	switch {
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "": // review 2 I1: "http://:80/" has a Host but no host name
		return "skipped non-HTTP URL"
	case u.User != nil:
		return "skipped URL with user information"
	}
	return ""
}

func fetch(ctx context.Context, client *http.Client, req *http.Request, limit int64, types ...string) ([]byte, error) {
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, failf(fmt.Sprintf("HTTP status %d", resp.StatusCode), nil)
	}
	if !contentTypeOK(resp.Header.Get("Content-Type"), types) {
		return nil, failf("unexpected content type", nil)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, failf(fmt.Sprintf("response larger than %d bytes", limit), nil)
	}
	return body, nil
}

// contentTypeOK checks the media type against the allowed list; "" in the list allows a
// response without a Content-Type header.
func contentTypeOK(header string, types []string) bool {
	if header == "" {
		for _, t := range types {
			if t == "" {
				return true
			}
		}
		return false
	}
	mt, _, err := mime.ParseMediaType(header)
	if err != nil {
		return false
	}
	for _, t := range types {
		if t != "" && mt == t {
			return true
		}
	}
	return false
}

// OCSP responses must be application/ocsp-response (RFC 6960 Appendix A.1).
var ocspTypes = []string{"application/ocsp-response"}

// CRL media types: application/pkix-crl (RFC 2585 §4.2) and those CAs commonly serve DER or PEM
// CRLs with; a missing header is accepted. Anything else (HTML, JSON, text) is refused (A5).
var crlTypes = []string{"application/pkix-crl", "application/x-pkcs7-crl", "application/x-x509-crl",
	"application/octet-stream", "binary/octet-stream", "application/x-pem-file", ""}

func ocspCheck(ctx context.Context, client *http.Client, u string, leaf, issuer *x509.Certificate) (Revocation, error) {
	reqBody, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		return Revocation{}, failf("OCSP request could not be built", err)
	}
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(reqBody))
	if err != nil {
		return Revocation{}, failf("skipped non-HTTP URL", err)
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	body, err := fetch(ctx, client, req, maxOCSPResponse, ocspTypes...)
	if err != nil {
		return Revocation{}, err
	}
	resp, err := ocsp.ParseResponseForCert(body, leaf, issuer)
	if err != nil {
		return Revocation{}, failf("response could not be parsed or verified", err)
	}
	r := Revocation{Checked: true, Method: "OCSP " + Display(u)}
	switch resp.Status {
	case ocsp.Good:
		r.Revoked, r.Detail = algo.No, "good"
	case ocsp.Revoked:
		r.Revoked, r.Detail = algo.Yes, "revoked at "+resp.RevokedAt.UTC().Format(time.RFC3339)
	default:
		return Revocation{}, failf("responder does not know the certificate", nil)
	}
	return r, nil
}

func crlCheck(ctx context.Context, client *http.Client, u string, leaf, issuer *x509.Certificate, now time.Time) (Revocation, error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return Revocation{}, failf("skipped non-HTTP URL", err)
	}
	body, err := fetch(ctx, client, req, maxCRL, crlTypes...)
	if err != nil {
		return Revocation{}, err
	}
	if blk, _ := pem.Decode(body); blk != nil && blk.Type == "X509 CRL" {
		body = blk.Bytes
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		return Revocation{}, failf("response could not be parsed", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return Revocation{}, failf("CRL signature does not verify", err)
	}
	if !crl.NextUpdate.IsZero() && now.After(crl.NextUpdate) {
		return Revocation{}, failf("CRL is stale (past its next update)", nil)
	}
	r := Revocation{Checked: true, Revoked: algo.No, Method: "CRL " + Display(u), Detail: "not listed"}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			r.Revoked, r.Detail = algo.Yes, "listed, revoked at "+e.RevocationTime.UTC().Format(time.RFC3339)
			break
		}
	}
	return r, nil
}
