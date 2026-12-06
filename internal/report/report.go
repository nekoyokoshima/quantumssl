// Package report renders results as text, JSON or Markdown. Output is deterministic for a given
// input and clock, so it can be golden-tested (spec/TESTING.md §4).
package report

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
	"github.com/nekoyokoshima/quantumssl/internal/version"
)

// Disclaimer is shown in every report (SPEC §1 non-goals).
const Disclaimer = "Advisory output only. This is not a compliance certification. Graded against NSA PP-26-4956 using the QuantumSSL rating guide."

// Formats lists the supported output formats.
var Formats = []string{"text", "json", "md", "html", "pdf"}

// Report is one run's output.
type Report struct {
	Tool      string       `json:"tool"`
	Build     version.Info `json:"build"`
	Generated time.Time    `json:"generated"`
	// AssessedAsOf is the time certificates, R15 and the deadlines were judged at (the clock,
	// or CLI --as-of; AsOfOverride is then set).
	AssessedAsOf  time.Time      `json:"assessed_as_of"`
	AsOfOverride  bool           `json:"as_of_override,omitempty"`
	Profile       rating.Profile `json:"profile"`
	RulesVersion  string         `json:"rules_version"`
	RatingVersion string         `json:"rating_version"`
	Disclaimer    string         `json:"disclaimer"`
	Items         []Item         `json:"items"`
}

// Item is the result for one input.
type Item struct {
	Source     string            `json:"source"`
	Error      string            `json:"error,omitempty"`
	Trust      *TrustView        `json:"trust,omitempty"`
	Chain      []CertView        `json:"chain,omitempty"`
	OtherCerts []CertView        `json:"other_certificates,omitempty"`
	Revocation *certs.Revocation `json:"revocation,omitempty"`
	InputNotes []string          `json:"input_notes,omitempty"`
	Result     *rating.Result    `json:"result,omitempty"`
	// TLS is the endpoint scan (quantumssl tls).
	TLS *tlsprobe.Result `json:"tls,omitempty"`
	// ChainKind says which client view the graded chain came from (TLS; D-070, D-085).
	ChainKind string `json:"chain_kind,omitempty"`
	// AlsoServed are the server's other chains (other client views): reported, not graded.
	AlsoServed []ServedChain `json:"also_served,omitempty"`
}

// ServedChain is a chain the server sends to another kind of client. It gets its own trust
// result and findings (including R15's browser_trust), but no grade and no caps.
type ServedChain struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	// SameAs names the chain kind it is identical to; the rest is then omitted.
	SameAs   string           `json:"same_as,omitempty"`
	Trust    *TrustView       `json:"trust,omitempty"`
	Chain    []CertView       `json:"chain,omitempty"`
	Findings []rating.Finding `json:"findings,omitempty"`
}

// ServedSame records a chain identical to another kind's chain.
func ServedSame(kind, source, sameAs string) ServedChain {
	return ServedChain{Kind: kind, Source: source, SameAs: sameAs}
}

// Served records another chain with its own assessment; res is its certificate-only rating,
// used only for findings.
func Served(kind, source string, a *certs.Assessment, res *rating.Result) ServedChain {
	it := CertItem(source, a, res)
	return ServedChain{Kind: kind, Source: source, Trust: it.Trust, Chain: it.Chain, Findings: res.Findings}
}

// TrustView summarises chain validation.
type TrustView struct {
	Status   rating.Trust `json:"status"`
	Detail   string       `json:"detail,omitempty"`
	Anchor   string       `json:"anchor,omitempty"`
	Hostname string       `json:"hostname,omitempty"`
	Mismatch bool         `json:"hostname_mismatch,omitempty"`
}

// CertView is the report's view of one certificate.
type CertView struct {
	Position  string   `json:"position"`
	Subject   string   `json:"subject"`
	Issuer    string   `json:"issuer"`
	Serial    string   `json:"serial,omitempty"`
	Key       string   `json:"key"`
	Signature string   `json:"signature"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	IsCA      bool     `json:"is_ca"`
	SANs      []string `json:"sans,omitempty"`
	OCSP      []string `json:"ocsp,omitempty"`
	CRLDP     []string `json:"crl_distribution_points,omitempty"`
	SHA256    string   `json:"sha256"`
}

func view(c *certs.Cert, pos string) CertView {
	return CertView{
		Position: pos, Subject: c.Subject, Issuer: c.Issuer, Serial: c.Serial,
		Key: c.Key.String(), Signature: c.Signature.Name,
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339),
		IsCA: c.IsCA, SANs: c.SANs, OCSP: c.OCSP, CRLDP: c.CRLDP, SHA256: c.SHA256,
	}
}

// CertItem builds the report item for a certificate assessment.
func CertItem(source string, a *certs.Assessment, res *rating.Result) Item {
	it := Item{Source: filepath.ToSlash(source), Result: res, InputNotes: a.Notes}
	it.Trust = &TrustView{Status: a.Trust, Detail: a.TrustDetail, Anchor: a.TrustAnchor, Hostname: a.Hostname, Mismatch: a.Mismatch}
	inChain := map[string]bool{}
	for i, c := range a.Chain {
		pos := "intermediate"
		switch {
		case i == 0:
			pos = "leaf"
		case i == len(a.Chain)-1 && a.RootKnown:
			pos = "root"
		}
		it.Chain = append(it.Chain, view(c, pos))
		inChain[c.SHA256] = true
	}
	for _, c := range a.Input {
		if !inChain[c.SHA256] {
			it.OtherCerts = append(it.OtherCerts, view(c, "unused"))
		}
	}
	if a.Revocation.Checked {
		rv := a.Revocation
		it.Revocation = &rv
	}
	return it
}

// ErrorItem builds the report item for an input that could not be processed.
func ErrorItem(source string, err error) Item {
	return Item{Source: filepath.ToSlash(source), Error: err.Error()}
}

// Options controls rendering.
type Options struct {
	Color bool
	// Origin is "CLI" or "portal" (the report header, SPEC §9.6).
	Origin string
	// Paper is the page size of HTML and PDF reports (default A4).
	Paper Paper
	// Generated is the generation time printed on HTML, Markdown and PDF reports; zero means the
	// report's own time (the CLI). The portal passes the download time.
	Generated time.Time
}

// meta is the Doc metadata for these options.
func (o Options) meta(r *Report) DocMeta {
	g := o.Generated
	if g.IsZero() {
		g = r.Generated
	}
	return DocMeta{Origin: o.Origin, Generated: g, Paper: o.Paper}
}

// Write renders the report in a format with no time limit (see WriteContext).
func Write(w io.Writer, format string, r *Report, o Options) error {
	return WriteContext(context.Background(), w, format, r, o)
}

// WriteContext renders the report in a format. The text, Markdown, HTML and PDF writers render a
// copy in which every string went through Clean (plan §7.2); JSON is the report as it is. ctx
// bounds PDF rendering (SPEC §9.6: the CLI and the portal give it 30 s).
func WriteContext(ctx context.Context, w io.Writer, format string, r *Report, o Options) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(r)
	case "text":
		c, err := cleanReport(r)
		if err != nil {
			return err
		}
		return writeText(w, c, o)
	case "md":
		return writeMarkdown(w, r, o)
	case "html":
		d, err := NewDoc(r, o.meta(r))
		if err != nil {
			return err
		}
		return WriteHTML(w, d)
	case "pdf":
		d, err := NewDoc(r, o.meta(r))
		if err != nil {
			return err
		}
		return WritePDF(ctx, w, d)
	}
	return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
}

// WriteComparison renders a comparison as html, md, pdf or json.
func WriteComparison(ctx context.Context, w io.Writer, format string, c *Comparison) error {
	switch format {
	case "html":
		return WriteComparisonHTML(w, c)
	case "md":
		return WriteComparisonMarkdown(w, c)
	case "pdf":
		return WriteComparisonPDF(ctx, w, c)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(c)
	}
	return fmt.Errorf("unknown comparison format %q (want html, md, pdf or json)", format)
}
