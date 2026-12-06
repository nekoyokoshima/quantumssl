// Package assess grades one TLS target or one certificate input. The CLI and the portal both
// call it, so they share one grading engine (docs/plans/phase-3a.md §2).
//
// The TLS path is split in two: ProbeTLS is the only step that connects to the target, and
// GradeTLS grades a probe result without any connection to it, so a stored probe can be graded
// again for another profile (plan G16).
package assess

import (
	"bytes"
	"context"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// Engine holds what every grading needs: the rules, the rating tables and the trust anchors.
type Engine struct {
	Rules  *rules.Rules
	Rating *rating.Engine
	Trust  *certs.TrustStore
}

// Options are the certificate assessment settings for one grading.
type Options struct {
	// Hostname is the name the leaf certificate is checked against (rating guide §2.1, M grade);
	// empty skips the check.
	Hostname string
	// Now is the assessment clock (validity, R15, deadlines).
	Now func() time.Time
	// Revocation, when set, enables OCSP and CRL checks with its client and limits. One checker
	// is made per grading, so the A5 per-scan budget and total time cover every chain of an
	// endpoint. A config without a client is refused (certs.ErrNoRevocationClient).
	Revocation *certs.RevocationConfig
}

// certOptions returns the certs options of one grading; the error is a revocation config
// without a client.
func (e *Engine) certOptions(o Options) (certs.Options, error) {
	co := certs.Options{Rules: e.Rules, Trust: e.Trust, Hostname: o.Hostname, Now: o.Now}
	if o.Revocation != nil {
		rc, err := certs.NewRevocationChecker(*o.Revocation)
		if err != nil {
			return certs.Options{}, err
		}
		co.Revocation = rc
	}
	return co, nil
}

// ProbeTLS runs the TLS probe against one target. It is the only step that connects to it.
func ProbeTLS(ctx context.Context, t tlsprobe.Target, opts tlsprobe.Options) (*tlsprobe.Result, error) {
	return tlsprobe.Scan(ctx, t, opts)
}

// GradeTLS grades a probe result for one profile. It does not connect to the target (revocation
// checks, when enabled, contact the CA's servers). The returned result is nil when the target
// could not be graded; the item then says why.
func (e *Engine) GradeTLS(ctx context.Context, source string, scan *tlsprobe.Result, profile rules.Profile, o Options) (report.Item, *rating.Result) {
	if !scan.ChainCollected() {
		return report.TLSNotCollectedItem(source, scan), nil
	}
	co, err := e.certOptions(o)
	if err != nil {
		return report.ErrorItem(source, err), nil
	}
	assess := func(chain [][]byte) (*certs.Assessment, error) {
		return certs.Assess(ctx, &certs.Bundle{Name: source, DER: chain}, co)
	}
	// D-070 / D-085: each profile is graded on the chain its client gets.
	pick, chainNote, _ := scan.ChainFor(profile)
	as, err := assess(pick.Chain)
	if err != nil {
		return report.TLSNotCollectedItem(source, scan), nil
	}
	res, err := e.Rating.RateEndpoint(scan.Endpoint(e.Rules, as.Evidence()), profile)
	if err != nil {
		return report.ErrorItem(source, err), nil
	}
	if chainNote != "" {
		res.Notes = append(res.Notes, chainNote)
	}
	it := report.TLSItem(source, scan, as, res)
	it.ChainKind = pick.Kind
	for _, other := range scan.Chains {
		if other.Kind == pick.Kind {
			continue
		}
		if sameChain(other.Chain, pick.Chain) {
			it.AlsoServed = append(it.AlsoServed, report.ServedSame(other.Kind, other.Source, pick.Kind))
			continue
		}
		if other.SameAs != "" && other.SameAs != pick.Kind {
			it.AlsoServed = append(it.AlsoServed, report.ServedSame(other.Kind, other.Source, other.SameAs))
			continue
		}
		oa, err := assess(other.Chain)
		if err != nil {
			continue
		}
		ores, err := e.Rating.RateCertificate(oa.Evidence(), profile)
		if err != nil {
			continue
		}
		it.AlsoServed = append(it.AlsoServed, report.Served(other.Kind, other.Source, oa, ores))
	}
	return it, res
}

// GradeCert grades a parsed certificate bundle with the certificate-only grade (rating guide
// §5). The returned result is nil when the bundle could not be graded; the item then says why.
func (e *Engine) GradeCert(ctx context.Context, source string, b *certs.Bundle, profile rules.Profile, o Options) (report.Item, *rating.Result) {
	co, err := e.certOptions(o)
	if err != nil {
		return report.ErrorItem(source, err), nil
	}
	as, err := certs.Assess(ctx, b, co)
	if err != nil {
		return report.ErrorItem(source, err), nil
	}
	res, err := e.Rating.RateCertificate(as.Evidence(), profile)
	if err != nil {
		return report.ErrorItem(source, err), nil
	}
	return report.CertItem(source, as, res), res
}

// CheckName is the name a TLS target's certificate is checked against: the explicit hostname,
// else the SNI, else the target host.
func CheckName(hostname, sni, host string) string {
	switch {
	case hostname != "":
		return hostname
	case sni != "":
		return sni
	}
	return host
}

// sameChain reports whether two collected chains are byte-for-byte identical.
func sameChain(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}
