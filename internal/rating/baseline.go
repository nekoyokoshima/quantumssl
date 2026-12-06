package rating

import (
	"strings"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
)

func lookupBaseline(rows []BaselineRow, f facts) (int, bool) {
	for _, r := range rows {
		if r.Match.matches(f) {
			return r.Score, true
		}
	}
	return 0, false
}

// keyBits returns a public key's RSA-equivalent strength for the baseline (D-032).
func (e *Engine) keyBits(k algo.Key) (int, bool) {
	b := e.cfg.Baseline
	switch {
	case k.Family == algo.FamilyRSA || k.Family == algo.FamilyDSA:
		return k.Bits, k.Bits > 0
	case k.Family == algo.FamilyECDSA:
		v, ok := b.CurveBits[k.Curve]
		return v, ok
	}
	if v, ok := b.ParamBits[k.Param]; ok {
		return v, true
	}
	if v, ok := b.FamilyBits[string(k.Family)]; ok {
		return v, true
	}
	if k.Family == algo.FamilySLHDSA {
		switch {
		case strings.Contains(k.Param, "128"):
			return b.ParamBits["ML-DSA-44"], true
		case strings.Contains(k.Param, "192"):
			return b.ParamBits["ML-DSA-65"], true
		case strings.Contains(k.Param, "256"):
			return b.ParamBits["ML-DSA-87"], true
		}
	}
	return 0, false
}

// baseline grades the endpoint with the unmodified SSL Labs 2009r tables (D-032).
func (e *Engine) baseline(ep *Endpoint) *Baseline {
	b := e.cfg.Baseline
	out := &Baseline{Label: b.Label, Caveat: b.Caveat}

	cat := func(name string, weight int, items []Item) Category {
		c := Category{Name: name, Weight: weight, Method: "best_plus_worst_over_2", Items: items}
		if len(items) == 0 {
			out.Notes = append(out.Notes, "Not assessed: "+name+".")
			return c
		}
		best, worst := items[0], items[0]
		for _, it := range items[1:] {
			if it.Score > best.Score {
				best = it
			}
			if it.Score < worst.Score {
				worst = it
			}
		}
		c.Best, c.Worst = &best, &worst
		c.Score = (best.Score + worst.Score) * 50
		return c
	}

	var protos []Item
	for _, id := range ep.Protocols {
		if s, ok := lookupBaseline(b.Protocol, protocolFacts(id)); ok {
			protos = append(protos, Item{Label: id, Score: s})
		}
	}

	serverBits, serverKnown := e.keyBits(ep.Cert.Leaf)
	if !serverKnown {
		out.Notes = append(out.Notes, "Server key strength unknown: key exchange strength uses the exchange alone.")
	}
	var kex []Item
	for _, k := range ep.KeyExchanges {
		f := facts{kind: k.Kind, weak: k.Kind == algo.KexWeakKey}
		bits := k.Bits
		if k.Group != "" {
			v, ok := b.GroupBits[k.Group]
			if !ok {
				out.Notes = append(out.Notes, "Not assessed: key exchange "+k.String()+".")
				continue
			}
			bits = v
		}
		if k.Kind == algo.KexECDHEOtherCurve {
			out.Notes = append(out.Notes, "Not assessed: key exchange "+k.String()+".")
			continue
		}
		if serverKnown && serverBits < bits && k.Kind != algo.KexAnonymous {
			bits = serverBits
		}
		f.bits = bits
		if s, ok := lookupBaseline(b.KeyExchange, f); ok {
			kex = append(kex, Item{Label: k.String(), Score: s})
		}
	}

	var ciphers []Item
	for _, id := range ep.Ciphers {
		bits, ok := b.CipherBits[id]
		if !ok {
			out.Notes = append(out.Notes, "Not assessed: cipher "+id+".")
			continue
		}
		if s, ok := lookupBaseline(b.Cipher, facts{bits: bits}); ok {
			ciphers = append(ciphers, Item{Label: id, Score: s})
		}
	}

	out.Categories = []Category{
		cat("protocol", b.Weights.Protocol, protos),
		cat("key_exchange", b.Weights.KeyExchange, kex),
		cat("cipher", b.Weights.Cipher, ciphers),
	}
	out.Score = combine(out.Categories)
	out.IfTrusted = e.letter(out.Score)
	c := &evalCtx{e: e, cert: &ep.Cert}
	out.Inspection = e.inspect(c, b.ExcludeInspection)
	out.Grade = e.special(out.Inspection, out.IfTrusted)
	return out
}
