package ssrf

import (
	_ "embed"
	"fmt"
	"net/netip"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The address tables are data (CLAUDE.md): blocklists.yaml is maintained by hand and
// special_purpose.yaml is generated from the IANA registries by TestSpecialPurposeMatchesIANA.

//go:embed blocklists.yaml
var blocklistsYAML []byte

//go:embed special_purpose.yaml
var specialPurposeYAML []byte

// Class is how an address may be used as a destination.
type Class int

const (
	// ClassPublic addresses may be dialed in both modes.
	ClassPublic Class = iota
	// ClassPrivate addresses may be dialed only in internal mode with QUANTUMSSL_ALLOW_PRIVATE.
	ClassPrivate
	// ClassBlocked addresses are never dialed.
	ClassBlocked
)

func (c Class) String() string {
	switch c {
	case ClassPublic:
		return "public"
	case ClassPrivate:
		return "private"
	}
	return "blocked"
}

// Verdict is the class of one address and the table row that decided it (for the audit log).
type Verdict struct {
	Class Class
	// Range is the matching table row, for example "127.0.0.0/8 Loopback (RFC 1122)"; empty for
	// a public address.
	Range string
}

type rangeRow struct {
	Prefix string `yaml:"prefix"`
	Name   string `yaml:"name"`
	Source string `yaml:"source"`
	RFC    string `yaml:"rfc"`
}

type entry struct {
	prefix netip.Prefix
	label  string
}

type tables struct {
	blocked, private, special []entry
	blockedNames              []string
	specialDomains            []string
}

var defaultTables = mustLoadTables()

func mustLoadTables() *tables {
	t, err := loadTables(blocklistsYAML, specialPurposeYAML)
	if err != nil {
		panic(err) // embedded data; TestTablesLoad covers it
	}
	return t
}

func loadTables(hand, special []byte) (*tables, error) {
	var h struct {
		AlwaysBlocked     []rangeRow `yaml:"always_blocked"`
		Private           []rangeRow `yaml:"private"`
		BlockedNames      []string   `yaml:"blocked_names"`
		SpecialUseDomains []string   `yaml:"special_use_domains"`
	}
	if err := yaml.Unmarshal(hand, &h); err != nil {
		return nil, fmt.Errorf("blocklists.yaml: %w", err)
	}
	var s struct {
		SpecialPurpose []rangeRow `yaml:"special_purpose"`
	}
	if err := yaml.Unmarshal(special, &s); err != nil {
		return nil, fmt.Errorf("special_purpose.yaml: %w", err)
	}
	t := &tables{blockedNames: h.BlockedNames, specialDomains: h.SpecialUseDomains}
	var err error
	if t.blocked, err = entries(h.AlwaysBlocked); err != nil {
		return nil, err
	}
	if t.private, err = entries(h.Private); err != nil {
		return nil, err
	}
	if t.special, err = entries(s.SpecialPurpose); err != nil {
		return nil, err
	}
	if len(t.blocked) == 0 || len(t.private) == 0 || len(t.special) == 0 || len(t.blockedNames) == 0 || len(t.specialDomains) == 0 {
		return nil, fmt.Errorf("ssrf: an address or name table is empty")
	}
	return t, nil
}

func entries(rows []rangeRow) ([]entry, error) {
	out := make([]entry, 0, len(rows))
	for _, r := range rows {
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("ssrf: bad prefix %q", r.Prefix)
		}
		src := r.Source
		if src == "" {
			src = r.RFC
		}
		if r.Name == "" || src == "" {
			return nil, fmt.Errorf("ssrf: %s has no name or source", r.Prefix)
		}
		out = append(out, entry{prefix: p, label: fmt.Sprintf("%s %s (%s)", p, r.Name, src)})
	}
	return out, nil
}

func match(es []entry, a netip.Addr) (string, bool) {
	for _, e := range es {
		if e.prefix.Contains(a) {
			return e.label, true
		}
	}
	return "", false
}

var (
	nat64WKP  = netip.MustParsePrefix("64:ff9b::/96") // RFC 6052 §2.1
	sixToFour = netip.MustParsePrefix("2002::/16")    // RFC 3056 §2
	global6   = netip.MustParsePrefix("2000::/3")     // RFC 4291 §2.4
)

// Embedded returns the IPv4 address embedded in a NAT64 well-known-prefix (RFC 6052 §2.2, the
// low 32 bits of a /96) or 6to4 (RFC 3056 §2, bits 16-47) address. Other prefixes that carry
// IPv4 addresses (64:ff9b:1::/48, ::/96, SIIT, Teredo) are blocked outright, so they are never
// decoded.
func Embedded(a netip.Addr) (netip.Addr, bool) {
	if !a.Is6() || a.Is4In6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case nat64WKP.Contains(a):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

// Classify returns the class of a as a destination, the same in both modes. Policy.CheckAddr
// adds the mode rules (private addresses) and requires IPv6 to be in 2000::/3.
func Classify(a netip.Addr) Verdict { return defaultTables.classify(a) }

func (t *tables) classify(a netip.Addr) Verdict {
	if !a.IsValid() || a.Zone() != "" {
		return Verdict{Class: ClassBlocked, Range: "invalid address or IPv6 zone"}
	}
	a = a.Unmap()
	if v4, ok := Embedded(a); ok {
		// Plan §11: blocked when the embedded IPv4 is blocked or private (private is not
		// reachable through a translator even with QUANTUMSSL_ALLOW_PRIVATE).
		v := t.classify(v4)
		if v.Class != ClassPublic {
			return Verdict{Class: ClassBlocked, Range: "embedded " + v4.String() + ": " + v.Range}
		}
		return v
	}
	if l, ok := match(t.blocked, a); ok {
		return Verdict{Class: ClassBlocked, Range: l}
	}
	if l, ok := match(t.private, a); ok {
		return Verdict{Class: ClassPrivate, Range: l}
	}
	if l, ok := match(t.special, a); ok {
		return Verdict{Class: ClassBlocked, Range: l}
	}
	return Verdict{Class: ClassPublic}
}

// blockedName reports whether a normalised name is in blocked_names.
func (t *tables) blockedName(name string) bool {
	for _, b := range t.blockedNames {
		if suffix, ok := strings.CutPrefix(b, "*."); ok {
			if strings.HasSuffix(name, "."+suffix) {
				return true
			}
		} else if name == b {
			return true
		}
	}
	return false
}

// specialUse reports whether a normalised name is in or under a special-use domain (G20).
func (t *tables) specialUse(name string) bool {
	for _, d := range t.specialDomains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}
