package rating

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

//go:embed rating.yaml
var embedded []byte

// StrList is a YAML value that may be a scalar or a sequence of strings.
type StrList []string

// UnmarshalYAML accepts "x" or [x, y].
func (s *StrList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*s = StrList{n.Value}
		return nil
	case yaml.SequenceNode:
		var v []string
		if err := n.Decode(&v); err != nil {
			return err
		}
		*s = v
		return nil
	}
	return fmt.Errorf("line %d: want a string or a list of strings", n.Line)
}

func (s StrList) has(v string) bool { return len(s) == 0 || slices.Contains(s, v) }

// Match selects a table row. Every set field must match; unset fields match anything.
type Match struct {
	Protocol StrList `yaml:"protocol"`
	Group    StrList `yaml:"group"`
	Kind     StrList `yaml:"kind"`
	Family   StrList `yaml:"family"`
	Param    StrList `yaml:"param"`
	Curve    StrList `yaml:"curve"`
	Hash     StrList `yaml:"hash"`
	Cipher   StrList `yaml:"cipher"`
	MinBits  *int    `yaml:"min_bits"`
	MaxBits  *int    `yaml:"max_bits"`
	Bits     *int    `yaml:"bits"`
	WeakKey  *bool   `yaml:"weak_key"`
}

// facts are the properties of one item that rows match against.
type facts struct {
	protocol, group, kind, family, param, curve, hash, cipher string
	bits                                                      int
	weak                                                      bool
}

func (m Match) matches(f facts) bool {
	if !m.Protocol.has(f.protocol) || !m.Group.has(f.group) || !m.Kind.has(f.kind) ||
		!m.Family.has(f.family) || !m.Param.has(f.param) || !m.Curve.has(f.curve) ||
		!m.Hash.has(f.hash) || !m.Cipher.has(f.cipher) {
		return false
	}
	if m.MinBits != nil && f.bits < *m.MinBits {
		return false
	}
	if m.MaxBits != nil && f.bits > *m.MaxBits {
		return false
	}
	if m.Bits != nil && f.bits != *m.Bits {
		return false
	}
	if m.WeakKey != nil && f.weak != *m.WeakKey {
		return false
	}
	return true
}

// Row is one row of a scoring table.
type Row struct {
	Match  Match                 `yaml:"match"`
	Score  map[rules.Profile]int `yaml:"score"`
	Source []string              `yaml:"source"`
	Note   string                `yaml:"note"`
}

// Table is a category scoring table.
type Table struct {
	Method string   `yaml:"method"`
	Source []string `yaml:"source"`
	Rows   []Row    `yaml:"rows"`
}

// AuthTables is the authentication category (rating guide §3.4).
type AuthTables struct {
	Method                     string   `yaml:"method"`
	SignatureIncludesSignerKey bool     `yaml:"signature_includes_signer_key"`
	Source                     []string `yaml:"source"`
	KeyRows                    []Row    `yaml:"key_rows"`
	SignatureRows              []Row    `yaml:"signature_rows"`
}

// Threshold maps a minimum score to a letter grade.
type Threshold struct {
	Min   int    `yaml:"min"`
	Grade string `yaml:"grade"`
}

// InspectionRule is a certificate-inspection condition that yields a special grade.
type InspectionRule struct {
	ID        string   `yaml:"id"`
	Predicate string   `yaml:"predicate"`
	Result    string   `yaml:"result"`
	Source    []string `yaml:"source"`
	Reason    string   `yaml:"reason"`
	Note      string   `yaml:"note"`
	// Remedy names a remedies.yaml entry per profile; Summary is the summary's lead (Phase 3d).
	Remedy  map[rules.Profile]string `yaml:"remedy"`
	Summary string                   `yaml:"summary"`
}

// CapOverride replaces a cap's predicate, reason or summary phrase for one profile.
type CapOverride struct {
	Predicate string `yaml:"predicate"`
	Reason    string `yaml:"reason"`
	Summary   string `yaml:"summary"`
}

// CapRule is one of R1 to R14.
type CapRule struct {
	ID               string                        `yaml:"id"`
	Scope            string                        `yaml:"scope"`
	Predicate        string                        `yaml:"predicate"`
	Effect           string                        `yaml:"effect"`
	Source           []string                      `yaml:"source"`
	Reason           string                        `yaml:"reason"`
	Note             string                        `yaml:"note"`
	ProfileOverrides map[rules.Profile]CapOverride `yaml:"profile_overrides"`
	// Remedy names a remedies.yaml entry per profile; Summary completes "Held at A- because …".
	Remedy  map[rules.Profile]string `yaml:"remedy"`
	Summary string                   `yaml:"summary"`
}

// summaryPhrase returns the cap's summary clause under a profile.
func (r CapRule) summaryPhrase(p rules.Profile) string {
	if o, ok := r.ProfileOverrides[p]; ok && o.Summary != "" {
		return o.Summary
	}
	return r.Summary
}

// SummaryConfig holds the phrases of the one-sentence grade summary (plan §6, D-123).
type SummaryConfig struct {
	APlus struct {
		Endpoint    map[rules.Profile]string `yaml:"endpoint"`
		Certificate map[rules.Profile]string `yaml:"certificate"`
	} `yaml:"aplus"`
	Requirements  map[string]map[rules.Profile]string       `yaml:"requirements"`
	Subjects      map[string]string                         `yaml:"subjects"`
	StatusPhrases map[rules.Status]map[rules.Profile]string `yaml:"status_phrases"`
	Issues        map[string]string                         `yaml:"issues"`
	CategoryOrder []string                                  `yaml:"category_order"`
	Source        []string                                  `yaml:"source"`
}

// BaselineRow is a row of the unmodified SSL guide tables.
type BaselineRow struct {
	Match Match `yaml:"match"`
	Score int   `yaml:"score"`
}

// Weights holds category weights in percent.
type Weights struct {
	Protocol       int      `yaml:"protocol"`
	KeyExchange    int      `yaml:"key_exchange"`
	Authentication int      `yaml:"authentication"`
	Cipher         int      `yaml:"cipher"`
	Source         []string `yaml:"source"`
}

// Config is the loaded, validated rating.yaml.
type Config struct {
	Version string            `yaml:"rating_version"`
	Sources map[string]string `yaml:"sources"`
	Grades  struct {
		Order             []string    `yaml:"order"`
		Thresholds        []Threshold `yaml:"thresholds"`
		SpecialPrecedence []string    `yaml:"special_precedence"`
		Source            []string    `yaml:"source"`
	} `yaml:"grades"`
	Weights        Weights          `yaml:"weights"`
	CertInspection []InspectionRule `yaml:"cert_inspection"`
	Protocol       Table            `yaml:"protocol"`
	KeyExchange    Table            `yaml:"key_exchange"`
	Authentication AuthTables       `yaml:"authentication"`
	Cipher         Table            `yaml:"cipher"`
	Caps           []CapRule        `yaml:"caps"`
	APlus          struct {
		Requires []string `yaml:"requires"`
		Source   []string `yaml:"source"`
	} `yaml:"aplus"`
	CertOnly struct {
		Caps         []string `yaml:"caps"`
		FindingsOnly []string `yaml:"findings_only"`
		APlus        struct {
			Requires []string `yaml:"requires"`
		} `yaml:"aplus"`
		LeafOnlyMessage string   `yaml:"leaf_only_message"`
		Source          []string `yaml:"source"`
	} `yaml:"cert_only"`
	Baseline struct {
		Label             string         `yaml:"label"`
		Caveat            string         `yaml:"caveat"`
		Weights           Weights        `yaml:"weights"`
		ExcludeInspection []string       `yaml:"exclude_inspection"`
		Source            []string       `yaml:"source"`
		Protocol          []BaselineRow  `yaml:"protocol"`
		KeyExchange       []BaselineRow  `yaml:"key_exchange"`
		Cipher            []BaselineRow  `yaml:"cipher"`
		GroupBits         map[string]int `yaml:"group_bits"`
		CurveBits         map[string]int `yaml:"curve_bits"`
		FamilyBits        map[string]int `yaml:"family_bits"`
		ParamBits         map[string]int `yaml:"param_bits"`
		CipherBits        map[string]int `yaml:"cipher_bits"`
	} `yaml:"baseline"`
	Checklist struct {
		Actions []ChecklistAction `yaml:"actions"`
	} `yaml:"checklist"`
	Summary SummaryConfig `yaml:"summary"`
}

// ChecklistAction configures one of the six advisory actions.
type ChecklistAction struct {
	N            int      `yaml:"n"`
	Title        string   `yaml:"title"`
	Derive       string   `yaml:"derive"`
	Categories   []string `yaml:"categories"`
	EndpointOnly bool     `yaml:"endpoint_only"`
	Source       []string `yaml:"source"`
}

// Known values checked by validation.
var (
	knownMethods  = map[string]bool{"best_plus_worst_over_2": true, "min_of_leaf_key_and_weakest_signature": true}
	knownDerive   = map[string]bool{"inventory": true, "mitigation": true}
	specialGrades = []string{"F", "T", "M"}
)

// ParseConfig decodes and validates a rating document against the predicate registry.
func ParseConfig(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("rating: decode: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("rating: %w", err)
	}
	return &c, nil
}

func (c *Config) validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	src := func(where string, s []string) {
		if len(s) == 0 {
			add("%s: no source", where)
		}
		for _, k := range s {
			if _, ok := c.Sources[k]; !ok {
				add("%s: unknown source key %q", where, k)
			}
		}
	}
	if c.Version == "" {
		add("rating_version is empty")
	}
	// remedyIDs checks that a rule names a remedy in every profile; that the IDs exist in
	// remedies.yaml is checked when the engine is built (CheckRemedies).
	remedyIDs := func(where string, m map[rules.Profile]string) {
		for _, p := range rules.Profiles {
			if m[p] == "" {
				add("%s: no remedy for profile %s", where, p)
			}
		}
	}

	// Grades.
	for _, g := range []string{"A+", "A", "A-", "B", "C", "D", "E", "F"} {
		if !slices.Contains(c.Grades.Order, g) {
			add("grades.order is missing %s", g)
		}
	}
	for i, t := range c.Grades.Thresholds {
		if !slices.Contains(c.Grades.Order, t.Grade) {
			add("grades.thresholds: unknown grade %q", t.Grade)
		}
		if i > 0 && t.Min >= c.Grades.Thresholds[i-1].Min {
			add("grades.thresholds must be in descending order")
		}
	}
	if n := len(c.Grades.Thresholds); n == 0 || c.Grades.Thresholds[n-1].Min != 0 {
		add("grades.thresholds must end with min 0")
	}
	if !slices.Equal(sortedCopy(c.Grades.SpecialPrecedence), sortedCopy(specialGrades)) {
		add("grades.special_precedence must list F, T and M")
	}
	src("grades", c.Grades.Source)

	// Weights.
	if w := c.Weights; w.Protocol+w.KeyExchange+w.Authentication+w.Cipher != 100 {
		add("weights must sum to 100")
	}
	src("weights", c.Weights.Source)
	if w := c.Baseline.Weights; w.Protocol+w.KeyExchange+w.Cipher != 100 || w.Authentication != 0 {
		add("baseline.weights must be protocol + key_exchange + cipher = 100")
	}

	// Tables.
	table := func(name string, method string, rows []Row, tsrc []string) {
		if !knownMethods[method] {
			add("%s: unknown method %q", name, method)
		}
		src(name, tsrc)
		if len(rows) == 0 {
			add("%s: no rows", name)
		}
		for i, r := range rows {
			where := fmt.Sprintf("%s row %d", name, i+1)
			src(where, r.Source)
			for _, p := range rules.Profiles {
				s, ok := r.Score[p]
				if !ok {
					add("%s: no score for profile %s", where, p)
				}
				if s < 0 || s > 100 {
					add("%s: score %d out of range", where, s)
				}
			}
			for p := range r.Score {
				if !slices.Contains(rules.Profiles, p) {
					add("%s: unknown profile %q", where, p)
				}
			}
		}
	}
	table("protocol", c.Protocol.Method, c.Protocol.Rows, c.Protocol.Source)
	table("key_exchange", c.KeyExchange.Method, c.KeyExchange.Rows, c.KeyExchange.Source)
	table("authentication.key_rows", c.Authentication.Method, c.Authentication.KeyRows, c.Authentication.Source)
	table("authentication.signature_rows", c.Authentication.Method, c.Authentication.SignatureRows, c.Authentication.Source)
	table("cipher", c.Cipher.Method, c.Cipher.Rows, c.Cipher.Source)

	// Inspection, caps, A+.
	for _, r := range c.CertInspection {
		if _, ok := predicates[r.Predicate]; !ok {
			add("cert_inspection/%s: unknown predicate %q", r.ID, r.Predicate)
		}
		if !slices.Contains(specialGrades, r.Result) {
			add("cert_inspection/%s: result must be F, T or M", r.ID)
		}
		src("cert_inspection/"+r.ID, r.Source)
		remedyIDs("cert_inspection/"+r.ID, r.Remedy)
		if r.Summary == "" {
			add("cert_inspection/%s: no summary lead", r.ID)
		}
	}
	capIDs := map[string]bool{}
	for _, r := range c.Caps {
		capIDs[r.ID] = true
		if _, ok := predicates[r.Predicate]; !ok {
			add("caps/%s: unknown predicate %q", r.ID, r.Predicate)
		}
		for p, o := range r.ProfileOverrides {
			if !slices.Contains(rules.Profiles, p) {
				add("caps/%s: unknown profile %q", r.ID, p)
			}
			if _, ok := predicates[o.Predicate]; o.Predicate != "" && !ok {
				add("caps/%s: unknown predicate %q", r.ID, o.Predicate)
			}
		}
		if r.Scope != "endpoint" && r.Scope != "certificate" {
			add("caps/%s: scope must be endpoint or certificate", r.ID)
		}
		if _, _, err := c.parseEffect(r.Effect); err != nil {
			add("caps/%s: %v", r.ID, err)
		}
		if r.Reason == "" {
			add("caps/%s: no reason", r.ID)
		}
		src("caps/"+r.ID, r.Source)
		remedyIDs("caps/"+r.ID, r.Remedy)
		if r.Summary == "" {
			add("caps/%s: no summary phrase", r.ID)
		}
	}
	for _, list := range [][]string{c.APlus.Requires, c.CertOnly.APlus.Requires} {
		if len(list) == 0 {
			add("aplus: no requirements")
		}
		for _, n := range list {
			if _, ok := requirements[n]; !ok {
				add("aplus: unknown requirement %q", n)
			}
		}
	}
	src("aplus", c.APlus.Source)
	for _, id := range append(slices.Clone(c.CertOnly.Caps), c.CertOnly.FindingsOnly...) {
		if !capIDs[id] {
			add("cert_only: unknown cap %q", id)
		}
	}
	src("cert_only", c.CertOnly.Source)

	// Baseline.
	for _, id := range c.Baseline.ExcludeInspection {
		if !slices.ContainsFunc(c.CertInspection, func(r InspectionRule) bool { return r.ID == id }) {
			add("baseline.exclude_inspection: unknown rule %q", id)
		}
	}
	if len(c.Baseline.Protocol) == 0 || len(c.Baseline.KeyExchange) == 0 || len(c.Baseline.Cipher) == 0 {
		add("baseline: protocol, key_exchange and cipher tables are required")
	}
	if c.Baseline.Caveat == "" {
		add("baseline: caveat is empty")
	}
	if c.Baseline.Label == "" {
		add("baseline: no label")
	}
	src("baseline", c.Baseline.Source)

	// Checklist.
	if len(c.Checklist.Actions) != 6 {
		add("checklist: want the six advisory actions")
	}
	for i, a := range c.Checklist.Actions {
		if a.N != i+1 {
			add("checklist: actions must be numbered 1 to 6 in order")
		}
		if (a.Derive == "") == (len(a.Categories) == 0) {
			add("checklist/%d: set derive or categories", a.N)
		}
		if a.Derive != "" && !knownDerive[a.Derive] {
			add("checklist/%d: unknown derive %q", a.N, a.Derive)
		}
		src(fmt.Sprintf("checklist/%d", a.N), a.Source)
	}
	c.validateSummary(add)
	src("summary", c.Summary.Source)
	return errors.Join(errs...)
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// parseEffect returns the grade an effect lowers to and whether it forces that grade.
func (c *Config) parseEffect(e string) (grade string, force bool, err error) {
	kind, g, ok := strings.Cut(e, ":")
	if !ok || (kind != "cap" && kind != "set") || !slices.Contains(c.Grades.Order, g) {
		return "", false, fmt.Errorf("bad effect %q (want cap:<grade> or set:<grade>)", e)
	}
	return g, kind == "set", nil
}

// summaryStatuses are the statuses the summary can name (Pass and Not applicable never are).
var summaryStatuses = []rules.Status{rules.Weak, rules.Interim, rules.PQCNonProfile, rules.Unknown}

// summaryCategories are the finding categories the summary can name.
var summaryCategories = []string{"key_exchange", "protocol", "cipher", "early_data", "leaf_key", "intermediate_key",
	"signature", "root_key", "browser_trust", "trust", "revocation_info"}

func (c *Config) validateSummary(add func(string, ...any)) {
	s := c.Summary
	for _, p := range rules.Profiles {
		if s.APlus.Endpoint[p] == "" || s.APlus.Certificate[p] == "" {
			add("summary.aplus: no sentence for profile %s", p)
		}
		for _, req := range append(slices.Clone(c.APlus.Requires), c.CertOnly.APlus.Requires...) {
			if s.Requirements[req][p] == "" {
				add("summary.requirements/%s: no phrase for profile %s", req, p)
			}
		}
		for _, st := range summaryStatuses {
			if s.StatusPhrases[st][p] == "" {
				add("summary.status_phrases/%s: no phrase for profile %s", st, p)
			}
		}
	}
	for req := range s.Requirements {
		if _, ok := requirements[req]; !ok {
			add("summary.requirements: unknown requirement %q", req)
		}
	}
	for _, cat := range summaryCategories {
		if s.Subjects[cat] == "" {
			add("summary.subjects: no subject for %s", cat)
		}
	}
	if !slices.Equal(sortedCopy(s.CategoryOrder), sortedCopy(summaryCategories)) {
		add("summary.category_order must list each finding category once: %v", summaryCategories)
	}
	for id, phrase := range s.Issues {
		if phrase == "" {
			add("summary.issues/%s: empty phrase", id)
		}
	}
}

// CheckRemedies checks every remedy ID rating.yaml names against the rule set's remedies.yaml.
func (c *Config) CheckRemedies(r *rules.Rules) error {
	var errs []error
	check := func(where string, m map[rules.Profile]string) {
		for _, p := range rules.Profiles {
			if _, ok := r.RemedyDefs()[m[p]]; !ok {
				errs = append(errs, fmt.Errorf("rating: %s: unknown remedy %q for %s", where, m[p], p))
			}
		}
	}
	for _, ci := range c.CertInspection {
		check("cert_inspection/"+ci.ID, ci.Remedy)
	}
	for _, cp := range c.Caps {
		check("caps/"+cp.ID, cp.Remedy)
	}
	for id := range c.Summary.Issues {
		if _, ok := r.RemedyDefs()[id]; !ok {
			errs = append(errs, fmt.Errorf("rating: summary.issues: unknown remedy %q", id))
		}
	}
	return errors.Join(errs...)
}
