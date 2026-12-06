package rules

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// TLS identification tables: cipher suites (IANA) and finite-field DH groups (RFC 5114, RFC 7919).
// They identify what a server negotiated; classification of the parts (key exchange, cipher)
// stays in rules.yaml.

//go:embed tls_suites.yaml
var embeddedSuites []byte

//go:embed dh_groups.yaml
var embeddedDHGroups []byte

// Suite key exchange kinds (the part of an IANA name before _WITH_).
const (
	SuiteKexRSA          = "rsa"
	SuiteKexRSAExport    = "rsa_export"
	SuiteKexDHE          = "dhe"
	SuiteKexDHEExport    = "dhe_export"
	SuiteKexDH           = "dh"
	SuiteKexDHExport     = "dh_export"
	SuiteKexDHAnon       = "dh_anon"
	SuiteKexDHAnonExport = "dh_anon_export"
	SuiteKexECDHE        = "ecdhe"
	SuiteKexECDH         = "ecdh"
	SuiteKexECDHAnon     = "ecdh_anon"
	SuiteKexNull         = "null"
	SuiteKexTLS13        = "tls13"
	SuiteKexSCSV         = "scsv"
)

// Suite is one TLS cipher suite from the IANA registry.
type Suite struct {
	Code uint16 `yaml:"code" json:"code"`
	Name string `yaml:"name" json:"name"`
	// Kex is the key exchange kind (Suite* constants, plus psk, dhe_psk, ecdhe_psk, rsa_psk,
	// srp, krb5, krb5_export, eccpwd and gost, which QuantumSSL never offers).
	Kex  string `yaml:"kex" json:"kex"`
	Auth string `yaml:"auth" json:"auth"`
	// Cipher is a rules.yaml cipher ID, or an ID with no rating guide row (UnscoredCiphers).
	Cipher string `yaml:"cipher" json:"cipher"`
	MAC    string `yaml:"mac" json:"mac"`
	// TLS13 marks TLS 1.3 suites; TLS12Only marks suites defined only for TLS 1.2 (AEAD or SHA-2 MAC).
	TLS13     bool `yaml:"tls13" json:"-"`
	TLS12Only bool `yaml:"tls12_only" json:"-"`
	// Offer is false for suites that need credentials an anonymous client cannot have
	// (PSK, SRP, Kerberos, ECCPWD) and for signalling values (DECISIONS D-074).
	Offer bool `yaml:"offer" json:"-"`
}

// UnscoredCiphers are bulk ciphers in registered TLS suites that spec/pqc-rating-guide.md §3.5
// does not cover. They are reported as UNKNOWN and never scored (D-054, D-074).
var UnscoredCiphers = []string{
	"SM4-GCM", "SM4-CCM", "AEGIS-128L", "AEGIS-256",
	"KUZNYECHIK", "MAGMA", "GOST28147", "BELT-CHE256", "BASH-PRG",
}

// DHGroup is a known finite-field Diffie-Hellman group.
type DHGroup struct {
	Name string `yaml:"name"`
	// Kind is "dhe_fixed_subgroup" (RFC 5114, IKE groups 22-24) or "group" (RFC 7919 named group).
	Kind     string   `yaml:"kind"`
	IKEGroup int      `yaml:"ike_group"`
	Bits     int      `yaml:"bits"`
	Source   []string `yaml:"source"`
	P        string   `yaml:"p"`
	G        string   `yaml:"g"`
	Q        string   `yaml:"q"`

	p, g, q *big.Int
}

// Prime returns p.
func (d DHGroup) Prime() *big.Int { return new(big.Int).Set(d.p) }

// Generator returns g.
func (d DHGroup) Generator() *big.Int { return new(big.Int).Set(d.g) }

// Order returns q.
func (d DHGroup) Order() *big.Int { return new(big.Int).Set(d.q) }

type suiteFile struct {
	Suites []Suite `yaml:"suites"`
}

type dhFile struct {
	Groups []DHGroup `yaml:"dh_groups"`
}

func strictDecode(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(v)
}

// ParseSuites decodes and validates a cipher suite table.
func ParseSuites(data []byte) ([]Suite, error) {
	var f suiteFile
	if err := strictDecode(data, &f); err != nil {
		return nil, fmt.Errorf("tls_suites: decode: %w", err)
	}
	var errs []error
	seen := map[uint16]bool{}
	for _, s := range f.Suites {
		if seen[s.Code] {
			errs = append(errs, fmt.Errorf("tls_suites: duplicate code 0x%04X", s.Code))
		}
		seen[s.Code] = true
		if !strings.HasPrefix(s.Name, "TLS_") || s.Kex == "" || s.Cipher == "" {
			errs = append(errs, fmt.Errorf("tls_suites: 0x%04X: name, kex and cipher are required", s.Code))
		}
	}
	if len(f.Suites) == 0 {
		errs = append(errs, errors.New("tls_suites: no suites"))
	}
	return f.Suites, errors.Join(errs...)
}

// ParseDHGroups decodes and validates a DH group table.
func ParseDHGroups(data []byte) ([]DHGroup, error) {
	var f dhFile
	if err := strictDecode(data, &f); err != nil {
		return nil, fmt.Errorf("dh_groups: decode: %w", err)
	}
	var errs []error
	for i := range f.Groups {
		g := &f.Groups[i]
		var ok1, ok2, ok3 bool
		g.p, ok1 = new(big.Int).SetString(strings.ReplaceAll(g.P, " ", ""), 16)
		g.g, ok2 = new(big.Int).SetString(strings.ReplaceAll(g.G, " ", ""), 16)
		g.q, ok3 = new(big.Int).SetString(strings.ReplaceAll(g.Q, " ", ""), 16)
		if !ok1 || !ok2 || !ok3 {
			errs = append(errs, fmt.Errorf("dh_groups/%s: p, g and q must be hexadecimal", g.Name))
			continue
		}
		if g.p.BitLen() != g.Bits {
			errs = append(errs, fmt.Errorf("dh_groups/%s: p has %d bits, want %d", g.Name, g.p.BitLen(), g.Bits))
		}
		if g.Kind != "dhe_fixed_subgroup" && g.Kind != "group" {
			errs = append(errs, fmt.Errorf("dh_groups/%s: unknown kind %q", g.Name, g.Kind))
		}
		if len(g.Source) == 0 {
			errs = append(errs, fmt.Errorf("dh_groups/%s: no source", g.Name))
		}
	}
	return f.Groups, errors.Join(errs...)
}

func (r *Rules) loadTLSTables(suites, dh []byte) error {
	s, err := ParseSuites(suites)
	if err != nil {
		return err
	}
	d, err := ParseDHGroups(dh)
	if err != nil {
		return err
	}
	for _, g := range d {
		r.checkSources("dh_groups/"+g.Name, g.Source, func(f string, a ...any) { err = errors.Join(err, fmt.Errorf(f, a...)) })
	}
	if err != nil {
		return err
	}
	r.suites, r.dhGroups = s, d
	r.suiteByCode = make(map[uint16]*Suite, len(s))
	for i := range r.suites {
		r.suiteByCode[r.suites[i].Code] = &r.suites[i]
	}
	return nil
}

// Suites returns every registered cipher suite, in code order.
func (r *Rules) Suites() []Suite { return slices.Clone(r.suites) }

// SuiteByCode returns the suite for an IANA code point.
func (r *Rules) SuiteByCode(code uint16) (Suite, bool) {
	s, ok := r.suiteByCode[code]
	if !ok {
		return Suite{}, false
	}
	return *s, true
}

// DHGroups returns the known finite-field DH groups.
func (r *Rules) DHGroups() []DHGroup { return slices.Clone(r.dhGroups) }

// DHGroupByPrime returns the known group whose prime is p.
func (r *Rules) DHGroupByPrime(p *big.Int) (DHGroup, bool) {
	for _, g := range r.dhGroups {
		if g.p.Cmp(p) == 0 {
			return g, true
		}
	}
	return DHGroup{}, false
}
