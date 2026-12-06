package rules

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed remedies.yaml
var embeddedRemedies []byte

// Position says which certificate a key remedy is about (remedies.yaml).
type Position string

const (
	// PosLeaf is the server (leaf) certificate.
	PosLeaf Position = "leaf"
	// PosCA is an intermediate's key, or a signature a CA made.
	PosCA Position = "ca"
	// PosRoot is the root of trust.
	PosRoot Position = "root"
)

// Positions lists the three key positions.
var Positions = []Position{PosLeaf, PosCA, PosRoot}

// Remedy IDs the Go code names for the findings it builds itself (remedies.yaml). A test in
// internal/rating checks these, the rows and rating.yaml against the file both ways.
const (
	RemedyEarlyDataOff       = "early-data-off"
	RemedyEarlyDataCheck     = "early-data-check"
	RemedyP256CAPublic       = "p256-ca-public"
	RemedyP256CAPrivateCNSA2 = "p256-ca-private-cnsa2"
	RemedyP256CAPrivateNIST  = "p256-ca-private-nist"
	RemedyTrustUntrusted     = "trust-untrusted"
	RemedyTrustIssuerMissing = "trust-issuer-missing"
	RemedyTrustUnverifiable  = "trust-unverifiable"
	RemedyRootUnknown        = "root-unknown"
	RemedyRevocationURL      = "revocation-url"
	RemedyKeyWeak            = "key-weak"
	RemedyUnknownProtocol    = "unknown-protocol"
	RemedyUnknownGroup       = "unknown-group"
	RemedyUnknownCipher      = "unknown-cipher"
	RemedyUnknownKey         = "unknown-key"
	RemedyUnknownSignature   = "unknown-signature"
)

// CodeRemedies lists the remedy IDs above.
var CodeRemedies = []string{
	RemedyEarlyDataOff, RemedyEarlyDataCheck, RemedyP256CAPublic, RemedyP256CAPrivateCNSA2,
	RemedyP256CAPrivateNIST, RemedyTrustUntrusted, RemedyTrustIssuerMissing, RemedyTrustUnverifiable,
	RemedyRootUnknown, RemedyRevocationURL, RemedyKeyWeak, RemedyUnknownProtocol, RemedyUnknownGroup,
	RemedyUnknownCipher, RemedyUnknownKey, RemedyUnknownSignature,
}

// namePlaceholder is replaced by the item's name from QuantumSSL's own tables.
const namePlaceholder = "{name}"

// RemedyText is one wording: the action, an optional reason, and its sources.
type RemedyText struct {
	Do     string   `yaml:"do"`
	Why    string   `yaml:"why"`
	Source []string `yaml:"source"`
}

// RemedyDef is one remedies.yaml entry: a single wording, or (for keys) one per position. A
// position's empty Why or Source falls back to the entry's.
type RemedyDef struct {
	RemedyText `yaml:",inline"`
	Leaf       *RemedyText `yaml:"leaf"`
	CA         *RemedyText `yaml:"ca"`
	Root       *RemedyText `yaml:"root"`
}

// Positional reports whether the entry has one wording per key position.
func (d RemedyDef) Positional() bool { return d.Leaf != nil || d.CA != nil || d.Root != nil }

// at returns the wording for a position (the entry's own wording when it is not positional).
func (d RemedyDef) at(pos Position) RemedyText {
	var t *RemedyText
	switch pos {
	case PosLeaf:
		t = d.Leaf
	case PosCA:
		t = d.CA
	case PosRoot:
		t = d.Root
	}
	if !d.Positional() || t == nil {
		return d.RemedyText
	}
	out := *t
	if out.Why == "" {
		out.Why = d.Why
	}
	if len(out.Source) == 0 {
		out.Source = d.Source
	}
	return out
}

// Texts returns every wording of the entry (one, or one per position) in a fixed order.
func (d RemedyDef) Texts() []RemedyText {
	if !d.Positional() {
		return []RemedyText{d.RemedyText}
	}
	return []RemedyText{d.at(PosLeaf), d.at(PosCA), d.at(PosRoot)}
}

// PlanLine is one line of the mitigation plan, per profile (advisory §6; G64).
type PlanLine struct {
	Text   map[Profile]string `yaml:"text"`
	Source []string           `yaml:"source"`
}

// Plan holds the mitigation plan's proposed path lines and interim option.
type Plan struct {
	TLS     PlanLine `yaml:"tls"`
	PKI     PlanLine `yaml:"pki"`
	Unknown PlanLine `yaml:"unknown"`
	Interim PlanLine `yaml:"interim"`
}

type remedyFile struct {
	Remedies map[string]RemedyDef `yaml:"remedies"`
	Plan     Plan                 `yaml:"plan"`
}

// Remedy is a resolved remedy: the sentence shown, its action (for the grade summary) and the
// source keys behind it.
type Remedy struct {
	Text    string
	Do      string
	Sources []string
}

// LoadRemedies decodes and validates remedies.yaml against the loaded rules: every row that can
// produce a status other than Pass names a remedy for that profile, and no Pass status has one.
func (r *Rules) LoadRemedies(data []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f remedyFile
	if err := dec.Decode(&f); err != nil {
		return fmt.Errorf("remedies: decode: %w", err)
	}
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("remedies: "+format, a...)) }

	ids := make([]string, 0, len(f.Remedies))
	for id := range f.Remedies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d := f.Remedies[id]
		if d.Positional() {
			if d.Leaf == nil || d.CA == nil || d.Root == nil {
				add("%s: a key remedy needs leaf, ca and root", id)
				continue
			}
			if d.Do != "" {
				add("%s: a key remedy sets do per position, not at the top", id)
			}
		}
		for _, t := range d.Texts() {
			if strings.TrimSpace(t.Do) == "" {
				add("%s: empty do", id)
			}
			if d.Positional() && strings.Contains(t.Do+t.Why, namePlaceholder) {
				add("%s: {name} is not allowed in a key remedy", id)
			}
			r.checkSources("remedies/"+id, t.Source, func(format string, a ...any) { add(format, a...) })
		}
	}
	for _, c := range CodeRemedies {
		if _, ok := f.Remedies[c]; !ok {
			add("%s: named in Go but missing", c)
		}
	}

	type table struct {
		positional bool
		withName   bool
	}
	check := func(t table, where string, e Entry, pass func(Profile) bool, required bool) {
		for _, p := range Profiles {
			id, has := e.Remedy[p]
			switch {
			case pass(p) && has:
				add("%s: %s is Pass but names remedy %q", where, p, id)
			case !pass(p) && !has && required:
				add("%s: %s is %s but has no remedy", where, p, e.Status[p])
			case has:
				d, ok := f.Remedies[id]
				switch {
				case !ok:
					add("%s: unknown remedy %q", where, id)
				case d.Positional() != t.positional:
					add("%s: remedy %q must %sbe a key remedy (leaf, ca, root)", where, id, map[bool]string{true: "", false: "not "}[t.positional])
				case !t.withName && strings.Contains(d.Do+d.Why, namePlaceholder):
					add("%s: remedy %q uses {name}, which this table cannot fill", where, id)
				}
			}
		}
		for p := range e.Remedy {
			if !slices.Contains(Profiles, p) {
				add("%s: remedy for unknown profile %q", where, p)
			}
		}
	}
	statusPass := func(e Entry) func(Profile) bool {
		return func(p Profile) bool { return e.Status[p] == Pass }
	}
	for _, e := range r.Protocols {
		check(table{false, true}, "protocols/"+e.ID, e.Entry, statusPass(e.Entry), true)
	}
	for _, e := range r.TLSGroups {
		check(table{false, true}, "tls_groups/"+e.Name, e.Entry, statusPass(e.Entry), true)
	}
	for _, e := range r.TLS12Kex {
		check(table{false, false}, fmt.Sprintf("tls12_key_exchange/%s/%d", e.Kind, e.MinBits), e.Entry, statusPass(e.Entry), true)
	}
	for _, e := range r.Ciphers {
		check(table{false, true}, "ciphers/"+e.ID, e.Entry, statusPass(e.Entry), true)
	}
	for _, e := range r.Hashes {
		check(table{false, true}, "hashes/"+e.ID, e.Entry, statusPass(e.Entry), true)
	}
	for _, e := range r.PublicKeys {
		where := "public_keys/" + string(e.Family) + "/" + e.Param + e.Curve
		pass := statusPass(e.Entry)
		if e.Context != nil {
			// Certificates are graded in the PKI context; a remedy covers any non-Pass context.
			pass = func(p Profile) bool {
				for _, bp := range e.Context {
					if bp[p] != Pass {
						return false
					}
				}
				return true
			}
		}
		check(table{true, false}, where, e.Entry, pass, true)
	}
	// SSH and IKE rows produce no findings before Phase 5; a remedy there is optional but checked.
	for _, e := range r.IKEGroups {
		check(table{false, true}, "ike_groups/"+e.Name, e.Entry, statusPass(e.Entry), false)
	}
	for _, list := range [][]NamedEntry{r.SSHKex, r.SSHHostKeys, r.SSHCiphers} {
		for _, e := range list {
			check(table{false, true}, "ssh/"+e.Name, e.Entry, statusPass(e.Entry), false)
		}
	}

	for name, l := range map[string]PlanLine{"tls": f.Plan.TLS, "pki": f.Plan.PKI, "unknown": f.Plan.Unknown, "interim": f.Plan.Interim} {
		for _, p := range Profiles {
			if strings.TrimSpace(l.Text[p]) == "" {
				add("plan/%s: no text for profile %s", name, p)
			}
		}
		r.checkSources("remedies/plan/"+name, l.Source, func(format string, a ...any) { add(format, a...) })
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	r.remedies, r.plan = f.Remedies, f.Plan
	return nil
}

// RemedyDefs returns the remedies by ID (for tests and the review table).
func (r *Rules) RemedyDefs() map[string]RemedyDef { return r.remedies }

// Remedy resolves a remedy for a position, filling {name} with an item name from QuantumSSL's
// own tables. It reports false for an empty or unknown ID.
func (r *Rules) Remedy(id string, pos Position, name string) (Remedy, bool) {
	d, ok := r.remedies[id]
	if id == "" || !ok {
		return Remedy{}, false
	}
	t := d.at(pos)
	fill := func(s string) string { return strings.ReplaceAll(s, namePlaceholder, name) }
	do := fill(t.Do)
	text := do
	if t.Why != "" {
		text += ": " + fill(t.Why)
	}
	return Remedy{Text: text + ".", Do: do, Sources: slices.Clone(t.Source)}, true
}

// PlanText returns a mitigation plan line ("tls", "pki", "unknown" or "interim") for a profile.
func (r *Rules) PlanText(line string, p Profile) string {
	switch line {
	case "tls":
		return r.plan.TLS.Text[p]
	case "pki":
		return r.plan.PKI.Text[p]
	case "unknown":
		return r.plan.Unknown.Text[p]
	case "interim":
		return r.plan.Interim.Text[p]
	}
	return ""
}
