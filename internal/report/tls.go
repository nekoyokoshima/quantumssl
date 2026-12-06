package report

import (
	"fmt"
	"strings"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// NotCollected is the error shown when a TLS scan could not collect the certificate chain:
// the inventory is reported, but there is no letter grade (DECISIONS D-068).
const NotCollected = "certificate chain not collected: no letter grade (the protocol, group and cipher inventory is below)"

// TLSItem builds the report item for a graded TLS endpoint.
func TLSItem(source string, scan *tlsprobe.Result, a *certs.Assessment, res *rating.Result) Item {
	it := CertItem(source, a, res)
	it.TLS = scan
	return it
}

// TLSNotCollectedItem builds the item for an endpoint whose chain could not be collected.
func TLSNotCollectedItem(source string, scan *tlsprobe.Result) Item {
	return Item{Source: source, Error: NotCollected, TLS: scan}
}

// tlsLines renders the scan as plain lines, shared by the text and Markdown writers.
func tlsLines(r *tlsprobe.Result) []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	// No empty brackets or values (owner's first-look review, 6 December 2026): a part with no
	// data is left out, a value that was not recorded is "not checked".
	target := r.Target
	if r.Address != "" {
		target += " (" + r.Address + ")"
	}
	if r.SNI != "" {
		target += ", SNI " + r.SNI
	}
	if r.StartTLS != "" {
		target += ", STARTTLS " + r.StartTLS
	}
	switch r.Connections {
	case 0:
		add("Target: %s", target)
	case 1:
		add("Target: %s, 1 connection", target)
	default:
		add("Target: %s, %d connections", target, r.Connections)
	}
	var on, off []string
	for _, p := range r.Protocols {
		if p.Supported {
			on = append(on, rules.ProtocolName(p.ID))
		} else {
			off = append(off, rules.ProtocolName(p.ID))
		}
	}
	add("Protocols accepted: %s; refused: %s", list(on), list(off))
	if len(r.Groups) > 0 {
		var gs []string
		for _, g := range r.Groups {
			if g.Via != "" {
				gs = append(gs, g.Name+" ("+g.Via+")")
			} else {
				gs = append(gs, g.Name)
			}
		}
		add("TLS 1.3 groups accepted: %s", strings.Join(gs, ", "))
	}
	if p := r.GroupPreference; p != nil {
		add("TLS 1.3 group a client offering all of them gets: %s (%s preference)", p.Selected, p.Order)
	}
	for _, ps := range r.Suites {
		var ss []string
		for _, s := range ps.Suites {
			ss = append(ss, s.Name)
		}
		add("Suites %s: %s", rules.ProtocolName(ps.Protocol), strings.Join(ss, ", "))
	}
	if len(r.SSLv2Ciphers) > 0 {
		add("SSL 2.0 ciphers: %s", strings.Join(r.SSLv2Ciphers, ", "))
	}
	if len(r.Curves) > 0 {
		var cs []string
		for _, c := range r.Curves {
			name := c.Name
			if !c.Recognised {
				name += " (other curve)"
			}
			cs = append(cs, name)
		}
		add("TLS 1.2 ECDHE curves: %s", strings.Join(cs, ", "))
	}
	for _, d := range r.DH {
		desc := fmt.Sprintf("%d-bit", d.Bits)
		if d.Name != "" {
			desc += " " + d.Name
		}
		if d.IKEGroup != 0 {
			desc += fmt.Sprintf(" (fixed subgroup, IKE group %d)", d.IKEGroup)
		}
		add("TLS 1.2 DHE group: %s", desc)
	}
	if r.RSAKeyTransportBits > 0 {
		add("RSA key transport: %d-bit key", r.RSAKeyTransportBits)
	}
	if r.StaticECDHCurve != "" {
		add("Static ECDH: %s", r.StaticECDHCurve)
	}
	early := "0-RTT early data: " + orNotChecked(string(r.EarlyData))
	if r.EarlyDataNote != "" {
		early += ". " + r.EarlyDataNote
	}
	add("%s", early)
	if x := r.Extras; x.SecureRenegotiation != "" || x.FallbackSCSV != "" || x.Compression != "" {
		add("Secure renegotiation: %s; TLS_FALLBACK_SCSV: %s; compression: %s",
			orNotChecked(x.SecureRenegotiation), orNotChecked(x.FallbackSCSV), orNotChecked(x.Compression))
	}
	if r.ChainSource != "" {
		add("Certificate chain from: %s", r.ChainSource)
	}
	for _, n := range r.Notes {
		add("Note: %s", n)
	}
	return out
}

// orNotChecked is a recorded value, or "not checked" when none was recorded.
func orNotChecked(v string) string {
	if v == "" {
		return "not checked"
	}
	return v
}

func list(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}
