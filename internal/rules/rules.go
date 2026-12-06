// Package rules classifies algorithms against the selected policy profile.
//
// All classification data lives in rules.yaml (embedded). This package loads and validates it,
// identifies algorithms from OIDs and code points, and returns a status per profile with the
// sources that justify it.
package rules

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
)

//go:embed rules.yaml
var embedded []byte

// Profile is a policy profile (SPEC section 5).
type Profile string

const (
	CNSA2 Profile = "cnsa2"
	NIST  Profile = "nist"
)

// Profiles lists every supported profile.
var Profiles = []Profile{CNSA2, NIST}

// ParseProfile validates a profile name.
func ParseProfile(s string) (Profile, error) {
	p := Profile(strings.ToLower(strings.TrimSpace(s)))
	if slices.Contains(Profiles, p) {
		return p, nil
	}
	return "", fmt.Errorf("unknown profile %q (want cnsa2 or nist)", s)
}

// Status is a finding status (SPEC section 5).
type Status string

const (
	Pass          Status = "PASS"
	Interim       Status = "INTERIM"
	PQCNonProfile Status = "PQC_NON_PROFILE"
	Weak          Status = "WEAK"
	Unknown       Status = "UNKNOWN"
	NotApplicable Status = "NOT_APPLICABLE"
)

var allStatuses = []Status{Pass, Interim, PQCNonProfile, Weak, Unknown, NotApplicable}

// Context says where a key or signature is used. Some hash-based signatures are approved only
// for software and firmware signing.
type Context string

const (
	ContextPKI         Context = "pki"
	ContextCodeSigning Context = "code_signing"
)

// ByProfile maps a profile to a status.
type ByProfile map[Profile]Status

// Entry holds the fields shared by every classification row.
type Entry struct {
	Status ByProfile `yaml:"status"`
	Source []string  `yaml:"source"`
	Note   string    `yaml:"note"`
	// ProfileNotes replace Note, and the profile's Interim note, under one profile (G65).
	ProfileNotes map[Profile]string `yaml:"profile_notes"`
	// Remedy names a remedies.yaml entry per profile whose status is not Pass (SPEC §14 row 3d).
	Remedy map[Profile]string `yaml:"remedy"`
}

// Classification is the result of classifying one algorithm under one profile.
type Classification struct {
	Status  Status   `json:"status"`
	Sources []string `json:"sources,omitempty"`
	Note    string   `json:"note,omitempty"`
	// NoteIsFinal is set when Note is the row's profile note: no Interim note is added to it.
	NoteIsFinal bool `json:"-"`
	// Remedy is the remedies.yaml ID for this status ("" when there is nothing to fix), and Name
	// the item's name from our own tables that fills {name}.
	Remedy string `json:"-"`
	Name   string `json:"-"`
}

// ProtocolEntry classifies a protocol version.
type ProtocolEntry struct {
	ID    string `yaml:"id"`
	Entry `yaml:",inline"`
}

// GroupEntry classifies a TLS named group.
type GroupEntry struct {
	Code     uint16 `yaml:"code"`
	Name     string `yaml:"name"`
	PQC      bool   `yaml:"pqc"`
	Obsolete bool   `yaml:"obsolete"`
	Entry    `yaml:",inline"`
}

// KexEntry classifies a TLS 1.2 key exchange that is not a named group.
type KexEntry struct {
	Kind    string `yaml:"kind"`
	MinBits int    `yaml:"min_bits"`
	Entry   `yaml:",inline"`
}

// IDEntry classifies a cipher or hash by identifier.
type IDEntry struct {
	ID    string `yaml:"id"`
	Entry `yaml:",inline"`
}

// NamedEntry classifies an SSH algorithm by name.
type NamedEntry struct {
	Name  string `yaml:"name"`
	Entry `yaml:",inline"`
}

// IKEGroupEntry classifies an IKE Diffie-Hellman group.
type IKEGroupEntry struct {
	ID    int    `yaml:"id"`
	Name  string `yaml:"name"`
	Entry `yaml:",inline"`
}

// KeyOIDEntry identifies a SubjectPublicKeyInfo algorithm.
type KeyOIDEntry struct {
	OID    string      `yaml:"oid"`
	Family algo.Family `yaml:"family"`
	Param  string      `yaml:"param"`
	Note   string      `yaml:"note"`
	Source []string    `yaml:"source"`
}

// CurveOIDEntry identifies a named elliptic curve.
type CurveOIDEntry struct {
	OID   string `yaml:"oid"`
	Curve string `yaml:"curve"`
	Bits  int    `yaml:"bits"`
}

// HashOIDEntry identifies a hash algorithm.
type HashOIDEntry struct {
	OID  string `yaml:"oid"`
	Hash string `yaml:"hash"`
}

// SigOIDEntry identifies a classical certificate signature algorithm.
type SigOIDEntry struct {
	OID    string      `yaml:"oid"`
	Name   string      `yaml:"name"`
	Family algo.Family `yaml:"family"`
	Hash   string      `yaml:"hash"`
	Source []string    `yaml:"source"`
}

// PublicKeyEntry classifies a public key. Either Status or Context is set.
type PublicKeyEntry struct {
	Family  algo.Family           `yaml:"family"`
	Param   string                `yaml:"param"`
	Curve   string                `yaml:"curve"`
	MinBits int                   `yaml:"min_bits"`
	Context map[Context]ByProfile `yaml:"context"`
	Entry   `yaml:",inline"`
}

// Rules is the loaded, validated rules.yaml.
type Rules struct {
	Version        string             `yaml:"rules_version"`
	StatusSeverity []Status           `yaml:"status_severity"`
	InterimNotes   map[Profile]string `yaml:"interim_notes"`
	Sources        map[string]string  `yaml:"sources"`

	Protocols   []ProtocolEntry  `yaml:"protocols"`
	TLSGroups   []GroupEntry     `yaml:"tls_groups"`
	TLS12Kex    []KexEntry       `yaml:"tls12_key_exchange"`
	Ciphers     []IDEntry        `yaml:"ciphers"`
	Hashes      []IDEntry        `yaml:"hashes"`
	KeyOIDs     []KeyOIDEntry    `yaml:"key_algorithm_oids"`
	CurveOIDs   []CurveOIDEntry  `yaml:"curve_oids"`
	SigOIDs     []SigOIDEntry    `yaml:"signature_algorithm_oids"`
	HashOIDs    []HashOIDEntry   `yaml:"hash_oids"`
	PublicKeys  []PublicKeyEntry `yaml:"public_keys"`
	IKEGroups   []IKEGroupEntry  `yaml:"ike_groups"`
	SSHKex      []NamedEntry     `yaml:"ssh_kex"`
	SSHHostKeys []NamedEntry     `yaml:"ssh_host_keys"`
	SSHCiphers  []NamedEntry     `yaml:"ssh_ciphers"`

	severity    map[Status]int
	groupByName map[string]*GroupEntry
	groupByCode map[uint16]*GroupEntry
	keyOID      map[string]*KeyOIDEntry
	curveOID    map[string]*CurveOIDEntry
	sigOID      map[string]*SigOIDEntry
	suites      []Suite
	suiteByCode map[uint16]*Suite
	dhGroups    []DHGroup
	deadlines   []Deadline
	tlsClients  []TLSClient
	remedies    map[string]RemedyDef
	plan        Plan
}

var loadOnce = sync.OnceValues(func() (*Rules, error) {
	r, err := Parse(embedded)
	if err != nil {
		return nil, err
	}
	if err := r.loadTLSTables(embeddedSuites, embeddedDHGroups); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if err := r.LoadDeadlines(embeddedDeadlines); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if err := r.LoadTLSClients(embeddedTLSClients); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	if err := r.LoadRemedies(embeddedRemedies); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return r, nil
})

// Load returns the embedded rules. The result is cached and must not be modified.
func Load() (*Rules, error) { return loadOnce() }

// MustLoad is Load for callers that cannot continue without the embedded rules (which are
// validated by tests).
func MustLoad() *Rules {
	r, err := Load()
	if err != nil {
		panic(err)
	}
	return r
}

// Parse decodes and validates a rules document.
func Parse(data []byte) (*Rules, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var r Rules
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("rules: decode: %w", err)
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	r.index()
	return &r, nil
}

func (r *Rules) validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if r.Version == "" {
		add("rules_version is empty")
	}
	if len(r.StatusSeverity) != len(allStatuses) {
		add("status_severity must list each of %v exactly once", allStatuses)
	} else {
		for _, s := range allStatuses {
			if !slices.Contains(r.StatusSeverity, s) {
				add("status_severity is missing %s", s)
			}
		}
	}
	for _, p := range Profiles {
		if r.InterimNotes[p] == "" {
			add("interim_notes has no text for profile %s", p)
		}
	}

	entry := func(where string, e Entry) {
		r.checkStatuses(where, e.Status, add)
		r.checkSources(where, e.Source, add)
	}
	for _, e := range r.Protocols {
		entry("protocols/"+e.ID, e.Entry)
	}
	codes, names := map[uint16]bool{}, map[string]bool{}
	for _, e := range r.TLSGroups {
		entry("tls_groups/"+e.Name, e.Entry)
		if codes[e.Code] || names[e.Name] {
			add("tls_groups/%s: duplicate code 0x%04X or name", e.Name, e.Code)
		}
		codes[e.Code], names[e.Name] = true, true
	}
	for _, e := range r.TLS12Kex {
		entry("tls12_key_exchange/"+e.Kind, e.Entry)
	}
	for _, e := range r.Ciphers {
		entry("ciphers/"+e.ID, e.Entry)
	}
	for _, e := range r.Hashes {
		entry("hashes/"+e.ID, e.Entry)
	}
	oids := map[string]bool{}
	for _, e := range r.KeyOIDs {
		if oids[e.OID] {
			add("key_algorithm_oids: duplicate %s", e.OID)
		}
		oids[e.OID] = true
		r.checkSources("key_algorithm_oids/"+e.OID, e.Source, add)
	}
	for _, e := range r.SigOIDs {
		for _, k := range r.KeyOIDs {
			if k.OID == e.OID && k.Family != e.Family {
				add("signature_algorithm_oids: %s is a %s key OID", e.OID, k.Family)
			}
		}
		r.checkSources("signature_algorithm_oids/"+e.OID, e.Source, add)
	}
	for _, e := range r.PublicKeys {
		where := "public_keys/" + string(e.Family) + "/" + e.Param + e.Curve
		switch {
		case e.Status != nil && e.Context != nil:
			add("%s: set status or context, not both", where)
		case e.Context != nil:
			for c, bp := range e.Context {
				if c != ContextPKI && c != ContextCodeSigning {
					add("%s: unknown context %q", where, c)
				}
				r.checkStatuses(where+"/"+string(c), bp, add)
			}
		default:
			r.checkStatuses(where, e.Status, add)
		}
		r.checkSources(where, e.Source, add)
	}
	for _, e := range r.IKEGroups {
		entry("ike_groups/"+e.Name, e.Entry)
	}
	for _, list := range [][]NamedEntry{r.SSHKex, r.SSHHostKeys, r.SSHCiphers} {
		for _, e := range list {
			entry("ssh/"+e.Name, e.Entry)
		}
	}
	return errors.Join(errs...)
}

func (r *Rules) checkStatuses(where string, bp ByProfile, add func(string, ...any)) {
	for _, p := range Profiles {
		s, ok := bp[p]
		if !ok {
			add("%s: no status for profile %s", where, p)
			continue
		}
		if !slices.Contains(allStatuses, s) {
			add("%s: unknown status %q", where, s)
		}
	}
	for p := range bp {
		if !slices.Contains(Profiles, p) {
			add("%s: unknown profile %q", where, p)
		}
	}
}

func (r *Rules) checkSources(where string, src []string, add func(string, ...any)) {
	if len(src) == 0 {
		add("%s: no source", where)
	}
	for _, s := range src {
		if _, ok := r.Sources[s]; !ok {
			add("%s: unknown source key %q", where, s)
		}
	}
}

func (r *Rules) index() {
	r.severity = map[Status]int{}
	for i, s := range r.StatusSeverity {
		r.severity[s] = i
	}
	r.groupByName = map[string]*GroupEntry{}
	r.groupByCode = map[uint16]*GroupEntry{}
	for i := range r.TLSGroups {
		g := &r.TLSGroups[i]
		r.groupByName[g.Name] = g
		r.groupByCode[g.Code] = g
	}
	r.keyOID = map[string]*KeyOIDEntry{}
	for i := range r.KeyOIDs {
		r.keyOID[r.KeyOIDs[i].OID] = &r.KeyOIDs[i]
	}
	r.curveOID = map[string]*CurveOIDEntry{}
	for i := range r.CurveOIDs {
		r.curveOID[r.CurveOIDs[i].OID] = &r.CurveOIDs[i]
	}
	r.sigOID = map[string]*SigOIDEntry{}
	for i := range r.SigOIDs {
		r.sigOID[r.SigOIDs[i].OID] = &r.SigOIDs[i]
	}
}

// SourceText returns the citation for a source key, or the key itself if unknown.
func (r *Rules) SourceText(key string) string {
	if t, ok := r.Sources[key]; ok {
		return t
	}
	return key
}

// InterimNote returns the text shown with INTERIM findings under a profile.
func (r *Rules) InterimNote(p Profile) string { return r.InterimNotes[p] }

// Worst returns the most severe status, using status_severity. It returns NotApplicable for no input.
func (r *Rules) Worst(statuses ...Status) Status {
	worst := NotApplicable
	for _, s := range statuses {
		if _, known := r.severity[s]; !known {
			s = Unknown
		}
		if r.rank(s) < r.rank(worst) {
			worst = s
		}
	}
	return worst
}

func (r *Rules) rank(s Status) int {
	if i, ok := r.severity[s]; ok {
		return i
	}
	return r.severity[Unknown]
}

// SortBySeverity sorts statuses worst first.
func (r *Rules) SortBySeverity(s []Status) {
	sort.SliceStable(s, func(i, j int) bool { return r.rank(s[i]) < r.rank(s[j]) })
}

func classify(e Entry, p Profile) Classification {
	c := Classification{Status: e.Status[p], Sources: e.Source, Note: e.Note, Remedy: e.Remedy[p]}
	if n, ok := e.ProfileNotes[p]; ok {
		c.Note, c.NoteIsFinal = n, true
	}
	return c
}

func unknown(note, remedy string) Classification {
	return Classification{Status: Unknown, Note: note, Remedy: remedy}
}

// Protocol classifies a protocol identifier such as "tls1.3".
func (r *Rules) Protocol(id string, p Profile) Classification {
	for _, e := range r.Protocols {
		if e.ID == id {
			c := classify(e.Entry, p)
			c.Name = ProtocolName(id)
			return c
		}
	}
	return unknown("unrecognised protocol "+id, RemedyUnknownProtocol)
}

// Group returns the named group entry.
func (r *Rules) Group(name string) (GroupEntry, bool) {
	g, ok := r.groupByName[name]
	if !ok {
		return GroupEntry{}, false
	}
	return *g, true
}

// GroupByCode returns the named group entry for an IANA code point.
func (r *Rules) GroupByCode(code uint16) (GroupEntry, bool) {
	g, ok := r.groupByCode[code]
	if !ok {
		return GroupEntry{}, false
	}
	return *g, true
}

// IsPQC reports whether a key exchange counts as post-quantum (rating guide §3.3; obsolete
// Kyber drafts do not).
func (r *Rules) IsPQC(k algo.KeyExchange) bool {
	if k.Group == "" {
		return false
	}
	g, ok := r.groupByName[k.Group]
	return ok && g.PQC
}

// KeyExchange classifies an accepted key exchange.
func (r *Rules) KeyExchange(k algo.KeyExchange, p Profile) Classification {
	if k.Group != "" {
		if g, ok := r.groupByName[k.Group]; ok {
			c := classify(g.Entry, p)
			c.Name = g.Name
			return c
		}
		return unknown("unrecognised group "+k.Group, RemedyUnknownGroup)
	}
	for _, e := range r.TLS12Kex {
		if e.Kind == k.Kind && k.Bits >= e.MinBits {
			return classify(e.Entry, p)
		}
	}
	return unknown("unrecognised key exchange "+k.String(), RemedyUnknownGroup)
}

// Cipher classifies a bulk cipher identifier such as "AES-256-GCM".
func (r *Rules) Cipher(id string, p Profile) Classification {
	return lookupID(r.Ciphers, id, p, "cipher", RemedyUnknownCipher)
}

// Hash classifies a hash identifier such as "SHA-384".
func (r *Rules) Hash(id string, p Profile) Classification {
	return lookupID(r.Hashes, id, p, "hash", RemedyUnknownSignature)
}

func lookupID(list []IDEntry, id string, p Profile, what, unknownRemedy string) Classification {
	for _, e := range list {
		if e.ID == id {
			c := classify(e.Entry, p)
			c.Name = id
			return c
		}
	}
	return unknown("unrecognised "+what+" "+id, unknownRemedy)
}

// IdentifyKeyOID returns the algorithm for a SubjectPublicKeyInfo OID.
func (r *Rules) IdentifyKeyOID(oid string) (KeyOIDEntry, bool) {
	e, ok := r.keyOID[oid]
	if !ok {
		return KeyOIDEntry{}, false
	}
	return *e, true
}

// IdentifyCurveOID returns the curve for a named-curve OID.
func (r *Rules) IdentifyCurveOID(oid string) (CurveOIDEntry, bool) {
	e, ok := r.curveOID[oid]
	if !ok {
		return CurveOIDEntry{}, false
	}
	return *e, true
}

// IdentifyHashOID returns the hash name for a hash algorithm OID.
func (r *Rules) IdentifyHashOID(oid string) (string, bool) {
	for _, e := range r.HashOIDs {
		if e.OID == oid {
			return e.Hash, true
		}
	}
	return "", false
}

// IdentifySignatureOID returns the signature algorithm for a signatureAlgorithm OID. PQC,
// composite and hash-based signatures use their key OIDs. For RSASSA-PSS the Hash is
// "from_params" and the caller fills it in from the parameters.
func (r *Rules) IdentifySignatureOID(oid string) (algo.Signature, bool) {
	if e, ok := r.sigOID[oid]; ok {
		return algo.Signature{Name: e.Name, Family: e.Family, Hash: e.Hash, OID: oid}, true
	}
	if e, ok := r.keyOID[oid]; ok && e.Param != "" && e.Family != algo.FamilyMLKEM {
		return algo.Signature{Name: e.Param, Family: e.Family, Param: e.Param, OID: oid}, true
	}
	if e, ok := r.keyOID[oid]; ok && (e.Family == algo.FamilyLMSHSS || e.Family == algo.FamilyXMSS || e.Family == algo.FamilyXMSSMT) {
		return algo.Signature{Name: string(e.Family), Family: e.Family, OID: oid}, true
	}
	return algo.Signature{Name: "unknown (" + oid + ")", Family: algo.FamilyUnknown, OID: oid}, false
}

func (e PublicKeyEntry) matches(k algo.Key) bool {
	if e.Family != k.Family {
		return false
	}
	if e.Param != "" && e.Param != k.Param {
		return false
	}
	if e.Curve != "" && e.Curve != k.Curve {
		return false
	}
	return k.Bits >= e.MinBits
}

// Key classifies a public key in a usage context.
func (r *Rules) Key(k algo.Key, p Profile, ctx Context) Classification {
	if k.Weak {
		return Classification{Status: Weak, Sources: []string{"ADV-1"}, Note: "known weak key: " + k.WeakReason, Remedy: RemedyKeyWeak}
	}
	for _, e := range r.PublicKeys {
		if !e.matches(k) {
			continue
		}
		if e.Context != nil {
			bp, ok := e.Context[ctx]
			if !ok {
				bp = e.Context[ContextPKI]
			}
			c := Classification{Status: bp[p], Sources: e.Source, Note: e.Note}
			if c.Status != Pass {
				c.Remedy = e.Remedy[p] // code signing is Pass where PKI is not (remedies.yaml)
			}
			return c
		}
		return classify(e.Entry, p)
	}
	return unknown("unrecognised public key "+k.String(), RemedyUnknownKey)
}

// Signature classifies a certificate signature algorithm. For RSA and ECDSA the status is the
// hash's status: the signing key's size is classified separately as that certificate's key.
func (r *Rules) Signature(s algo.Signature, p Profile, ctx Context) Classification {
	switch s.Family {
	case algo.FamilyRSA, algo.FamilyECDSA:
		return r.Hash(s.Hash, p)
	case algo.FamilyDSA:
		fam := r.Key(algo.Key{Family: algo.FamilyDSA}, p, ctx)
		h := r.Hash(s.Hash, p)
		if r.Worst(fam.Status, h.Status) == h.Status {
			return h
		}
		return fam
	case algo.FamilyUnknown, "":
		return unknown("unrecognised signature algorithm "+s.Name, RemedyUnknownSignature)
	}
	return r.Key(algo.Key{Family: s.Family, Param: s.Param}, p, ctx)
}

// SSHKexStatus classifies an SSH key exchange method name.
func (r *Rules) SSHKexStatus(name string, p Profile) Classification {
	return lookupNamed(r.SSHKex, name, p, "SSH key exchange")
}

func lookupNamed(list []NamedEntry, name string, p Profile, what string) Classification {
	for _, e := range list {
		if e.Name == name {
			return classify(e.Entry, p)
		}
	}
	return unknown("unrecognised "+what+" "+name, "")
}

// IKEGroup classifies an IKE Diffie-Hellman group number.
func (r *Rules) IKEGroup(id int, p Profile) Classification {
	for _, e := range r.IKEGroups {
		if e.ID == id {
			return classify(e.Entry, p)
		}
	}
	return unknown(fmt.Sprintf("unrecognised IKE group %d", id), "")
}
