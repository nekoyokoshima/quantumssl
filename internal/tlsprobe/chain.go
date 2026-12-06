package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"strings"

	"golang.org/x/crypto/cryptobyte"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// goCurveIDs maps rules.yaml group names to the groups Go's crypto/tls can negotiate
// (Go 1.27: MLKEM1024 is opt-in; D-064).
var goCurveIDs = map[string]tls.CurveID{
	"MLKEM1024":          tls.MLKEM1024,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"X25519MLKEM768":     tls.X25519MLKEM768,
	"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
	"secp384r1":          tls.CurveP384,
	"secp521r1":          tls.CurveP521,
	"x25519":             tls.X25519,
	"secp256r1":          tls.CurveP256,
}

// goCurves returns the Go curve IDs for the named groups, in rules.yaml order. With no names it
// returns every group Go supports.
func goCurves(rl *rules.Rules, names []string) []tls.CurveID {
	var out []tls.CurveID
	for _, g := range rl.TLSGroups {
		id, ok := goCurveIDs[g.Name]
		if ok && (names == nil || containsString(names, g.Name)) {
			out = append(out, id)
		}
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// handshakeResult is the outcome of a full crypto/tls handshake.
type handshakeResult struct {
	Version       uint16
	Chain         [][]byte
	EarlyData     algo.Tri
	EarlyDataNote string
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// handshake runs a crypto/tls client handshake: the fallback when the probe's own TLS 1.3
// handshake cannot complete (D-077). Certificate verification is off because the chain is
// verified separately by internal/certs (SPEC §8.1). It does not inspect session tickets. A nil
// result means the handshake failed; an error means the scan must stop.
func (s *scanner) handshake(ctx context.Context, curves []tls.CurveID, minV, maxV uint16) (*handshakeResult, error) {
	c, err := s.dial(ctx)
	if err != nil {
		if errors.Is(err, ErrTooManyConnections) || ctx.Err() != nil {
			return nil, err
		}
		return nil, nil
	}
	defer c.Close()
	cfg := &tls.Config{
		ServerName:         s.sni,
		InsecureSkipVerify: true, // #nosec G402 -- the chain is collected here and verified in internal/certs
		MinVersion:         minV,
		MaxVersion:         maxV,
		CurvePreferences:   curves,
	}
	tc := tls.Client(c, cfg)
	hctx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		return nil, nil
	}
	st := tc.ConnectionState()
	hr := &handshakeResult{Version: st.Version, EarlyData: algo.Unknown,
		EarlyDataNote: "0-RTT could not be checked: only the crypto/tls fallback handshake completed."}
	for _, cert := range st.PeerCertificates {
		hr.Chain = append(hr.Chain, cert.Raw)
	}
	return hr, nil
}

// parseTickets reads NewSessionTicket messages (RFC 9846 §4.6.1) and their early_data extension.
func parseTickets(hs []byte) ([]uint32, error) {
	var out []uint32
	s := cryptobyte.String(hs)
	for !s.Empty() {
		var typ uint8
		var body cryptobyte.String
		if !s.ReadUint8(&typ) || !s.ReadUint24LengthPrefixed(&body) {
			return nil, errors.New("malformed post-handshake message")
		}
		if typ != typeNewSessionTicket {
			continue // e.g. KeyUpdate
		}
		var lifetime, ageAdd uint32
		var nonce, ticket, exts cryptobyte.String
		if !body.ReadUint32(&lifetime) || !body.ReadUint32(&ageAdd) || !body.ReadUint8LengthPrefixed(&nonce) ||
			!body.ReadUint16LengthPrefixed(&ticket) || !body.ReadUint16LengthPrefixed(&exts) {
			return nil, errors.New("malformed NewSessionTicket")
		}
		var maxEarly uint32
		for !exts.Empty() {
			var et uint16
			var ed cryptobyte.String
			if !exts.ReadUint16(&et) || !exts.ReadUint16LengthPrefixed(&ed) {
				return nil, errors.New("malformed NewSessionTicket extension")
			}
			if et == extEarlyData && !ed.ReadUint32(&maxEarly) {
				return nil, errors.New("malformed early_data extension")
			}
		}
		out = append(out, maxEarly)
	}
	return out, nil
}

// collectChain gets the certificate chain and the 0-RTT status (SPEC §8.1, D-068, D-069,
// D-077). For TLS 1.3 the chain is encrypted, so the probe completes its own handshake (falling
// back to crypto/tls); for TLS 1.2 and earlier the cleartext Certificate message is used.
func (s *scanner) collectChain(ctx context.Context, tls13 bool, top []legacyFlight) error {
	r := s.res
	var legacyChain [][]byte
	for _, f := range top {
		if len(f.resp.Certs) > 0 {
			legacyChain = f.resp.Certs
			break
		}
	}
	if !tls13 {
		r.EarlyData, r.EarlyDataNote = algo.No, "TLS 1.3 is not supported, so 0-RTT is not possible."
		if legacyChain != nil {
			r.addChain(ChainAny, ProtocolID(top[0].version)+" Certificate message", legacyChain)
		}
		return nil
	}
	// The group a real client gets first, then the other accepted groups the probe can compute.
	var order []uint16
	if r.GroupPreference != nil {
		if g, ok := s.o.Rules.Group(r.GroupPreference.Selected); ok {
			order = append(order, g.Code)
		}
	}
	for _, g := range r.Groups {
		if !slices.Contains(order, g.Code) {
			order = append(order, g.Code)
		}
	}
	if len(r.Groups) == 0 {
		order = computableGroups
	}
	suites := ownSuites
	for _, ps := range r.Suites {
		if ps.Protocol != algo.TLS13 {
			continue
		}
		var ok []uint16
		for _, su := range ps.Suites {
			if slices.Contains(ownSuites, su.Code) {
				ok = append(ok, su.Code)
			}
		}
		if len(ok) > 0 {
			suites = ok
		}
	}
	// D-070 / D-085: one handshake per client view. The ML-DSA-only and Chrome probes decide
	// the graded chains (Result.ChainFor); Chrome's classical schemes run only when the server
	// has an ML-DSA chain, to find its classical one; every scheme is the last resort.
	try := func(kind string, sigAlgs []uint16, label string) (*handshakeResult, string, error) {
		tried := 0
		var fails []string
		for _, g := range order {
			if !slices.Contains(computableGroups, g) || tried == 2 {
				continue
			}
			tried++
			hs, why, err := s.ownHandshake(ctx, g, suites, sigAlgs)
			if err != nil {
				return nil, "", err
			}
			if hs != nil {
				src := "TLS 1.3 handshake (" + groupName(s, g) + ")"
				if label != "" {
					src = "TLS 1.3 handshake (" + groupName(s, g) + ", " + label + ")"
				}
				r.addChain(kind, src, hs.Chain)
				return hs, "", nil
			}
			fails = append(fails, groupName(s, g)+": "+why)
		}
		return nil, strings.Join(fails, "; "), nil
	}
	mldsa, chrome := s.clientSchemes(rules.ClientMLDSA), s.clientSchemes(rules.ClientChrome)
	var early *handshakeResult
	mld, mldWhy, err := try(ChainMLDSA, mldsa, "ML-DSA signature_algorithms")
	if err != nil {
		return err
	}
	r.browserTried = true
	br, brWhy, err := try(ChainBrowser, chrome, "Chrome signature_algorithms")
	if err != nil {
		return err
	}
	if mld != nil {
		if _, _, err := try(ChainClassical, without(chrome, mldsa), "Chrome classical signature_algorithms"); err != nil {
			return err
		}
	}
	switch {
	case br != nil:
		early = br
	case mld != nil:
		early = mld
	}
	if mld == nil && mldWhy != "" {
		s.note("No ML-DSA certificate: a handshake offering only ML-DSA signature_algorithms did not complete (%s).", mldWhy)
	}
	if br == nil && brWhy != "" {
		s.note("A handshake offering Chrome's signature_algorithms did not complete (%s).", brWhy)
	}
	if early == nil {
		hs, why, err := try(ChainAny, DefaultSignatureSchemes, "")
		if err != nil {
			return err
		}
		if hs == nil && why != "" {
			s.note("Own TLS 1.3 handshake did not complete: %s", why)
		}
		early = hs
	}
	if early != nil {
		r.EarlyData, r.EarlyDataNote = early.EarlyData, early.EarlyDataNote
		return nil
	}
	var names []string
	for _, g := range r.Groups {
		names = append(names, g.Name)
	}
	if curves := goCurves(s.o.Rules, names); len(curves) > 0 || len(names) == 0 {
		if len(names) == 0 {
			curves = goCurves(s.o.Rules, nil)
		}
		hs, err := s.handshake(ctx, curves, tls.VersionTLS13, tls.VersionTLS13)
		if err != nil {
			return err
		}
		if hs != nil {
			r.addChain(ChainAny, "TLS 1.3 handshake (crypto/tls fallback)", hs.Chain)
			r.EarlyData, r.EarlyDataNote = hs.EarlyData, hs.EarlyDataNote
			return nil
		}
	}
	r.EarlyData, r.EarlyDataNote = algo.Unknown, "0-RTT could not be checked: no TLS 1.3 handshake completed."
	if legacyChain != nil {
		r.addChain(ChainAny, ProtocolID(top[0].version)+" Certificate message (TLS 1.3 handshake failed)", legacyChain)
		s.note("The TLS 1.3 certificate chain could not be collected; the TLS 1.2 chain was graded instead.")
	}
	return nil
}

// clientSchemes returns a client view's signature_algorithms from rules (tls_clients.yaml,
// D-085). The loader guarantees the ml-dsa and chrome views exist.
func (s *scanner) clientSchemes(id string) []uint16 {
	c, _ := s.o.Rules.TLSClient(id)
	return c.SignatureAlgorithms
}

// without returns list minus every code in drop, keeping the order: Chrome's list without
// ML-DSA is the "classical" client view.
func without(list, drop []uint16) []uint16 {
	var out []uint16
	for _, c := range list {
		if !slices.Contains(drop, c) {
			out = append(out, c)
		}
	}
	return out
}
