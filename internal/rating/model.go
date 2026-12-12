package rating

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Profile is re-exported for callers that only use this package.
type Profile = rules.Profile

const (
	CNSA2 = rules.CNSA2
	NIST  = rules.NIST
)

// Trust is the outcome of chain validation.
type Trust string

const (
	// Trusted: the chain validates to a trust anchor.
	Trusted Trust = "trusted"
	// Untrusted: self-signed leaf, unknown CA or another validation error (grade T).
	Untrusted Trust = "untrusted"
	// IssuerMissing: only a leaf was supplied and its issuer is not available (D-040). Not T.
	IssuerMissing Trust = "issuer_missing"
	// Unverifiable: a signature algorithm in the chain cannot be verified by QuantumSSL. Not T.
	Unverifiable Trust = "unverifiable"
)

// AnchorKind says whether a chain ends at a public or a private trust anchor (rating guide R15).
type AnchorKind string

const (
	// AnchorPublic: a CA certificate in the chain is a Chrome Root Store TLS anchor.
	AnchorPublic AnchorKind = "public"
	// AnchorPrivate: the chain ends at a known root or anchor that is not in the Chrome Root
	// Store (a --ca-bundle anchor, a portal admin anchor, or a locally installed root).
	AnchorPrivate AnchorKind = "private"
	// AnchorUnknown: the top of the chain is not known.
	AnchorUnknown AnchorKind = "unknown"
)

// SignatureEvidence is one signature in the chain (leaf and intermediates; never the root's
// self-signature).
type SignatureEvidence struct {
	// Subject names the certificate that carries the signature, for the report.
	Subject   string         `json:"subject"`
	Signature algo.Signature `json:"signature"`
	// SignerKey is the issuer's public key, when known.
	SignerKey *algo.Key `json:"signer_key,omitempty"`
}

// CertEvidence is everything the rating engine needs from certificate inspection.
type CertEvidence struct {
	LeafSubject string   `json:"leaf_subject"`
	Leaf        algo.Key `json:"leaf_key"`
	LeafIsCA    bool     `json:"leaf_is_ca"`
	// Intermediates are the keys of CA certificates between the leaf and the root of trust.
	Intermediates []algo.Key `json:"intermediates,omitempty"`
	// IntermediateSubjects names the certificates in Intermediates (same order).
	IntermediateSubjects []string            `json:"intermediate_subjects,omitempty"`
	Signatures           []SignatureEvidence `json:"signatures"`
	// Root is the root of trust's key, when a root is known (supplied or found in a trust store).
	Root        *algo.Key `json:"root_key,omitempty"`
	RootSubject string    `json:"root_subject,omitempty"`
	// RootSameAsLeaf is set when the root of trust is the leaf's own CA certificate: the same raw
	// subject and the same public key. Subjects here are display strings (D-109) and are never
	// compared.
	RootSameAsLeaf bool `json:"root_same_as_leaf,omitempty"`

	Trust       Trust  `json:"trust"`
	TrustDetail string `json:"trust_detail,omitempty"`
	TrustAnchor string `json:"trust_anchor,omitempty"`
	// AnchorKind is public or private for Chrome's P-256 CA distrust (R15, DECISIONS D-083).
	AnchorKind AnchorKind `json:"anchor_kind,omitempty"`
	// AssessedAt is the injected clock's time (CLI --as-of). R15 and the deadlines use it; zero
	// means unknown, and R15 then blocks A+ (D-038).
	AssessedAt time.Time `json:"assessed_at"`
	// LeafOnly is set when only the leaf certificate was supplied.
	LeafOnly bool `json:"leaf_only"`

	HostnameChecked  bool `json:"hostname_checked"`
	HostnameMismatch bool `json:"hostname_mismatch"`
	NotYetValid      bool `json:"not_yet_valid"`
	Expired          bool `json:"expired"`
	// Revoked is Yes or No only when revocation was actually checked.
	Revoked          algo.Tri `json:"revoked"`
	HasRevocationURL bool     `json:"has_revocation_url"`
}

// Endpoint is a TLS server's observed configuration plus its certificate evidence.
type Endpoint struct {
	Protocols    []string           `json:"protocols"`
	KeyExchanges []algo.KeyExchange `json:"key_exchanges"`
	Ciphers      []string           `json:"ciphers"`
	EarlyData    algo.Tri           `json:"early_data"`
	Cert         CertEvidence       `json:"certificate"`
}

// Score is an overall score in ten-thousandths of a point, so weighted sums stay exact (D-030).
type Score int

// FromPoints converts whole points to a Score.
func FromPoints(p int) Score { return Score(p * 10000) }

// String formats the score with only the decimals it needs, e.g. "62.5" or "80".
func (s Score) String() string {
	whole, frac := int(s)/10000, int(s)%10000
	if frac == 0 {
		return strconv.Itoa(whole)
	}
	f := strings.TrimRight(strconv.Itoa(10000 + frac)[1:], "0")
	return strconv.Itoa(whole) + "." + f
}

// MarshalJSON writes the score as a JSON number.
func (s Score) MarshalJSON() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalJSON reads a JSON number with up to four decimals.
func (s *Score) UnmarshalJSON(b []byte) error {
	str := string(b)
	whole, frac, _ := strings.Cut(str, ".")
	if len(frac) > 4 {
		return fmt.Errorf("score %s: more than four decimals", str)
	}
	w, err := strconv.Atoi(whole)
	if err != nil {
		return fmt.Errorf("score %s: %w", str, err)
	}
	f := 0
	if frac != "" {
		if f, err = strconv.Atoi((frac + "000")[:4]); err != nil {
			return fmt.Errorf("score %s: %w", str, err)
		}
	}
	*s = Score(w*10000 + f)
	return nil
}

// Item is one scored item within a category (a protocol, group, cipher, key or signature).
type Item struct {
	Label   string   `json:"label"`
	Score   int      `json:"score"`
	Sources []string `json:"sources,omitempty"`
}

// Category is one scored category. Score is in hundredths of a point.
type Category struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"`
	// Score is in hundredths of a point (e.g. 9000 = 90).
	Score  int    `json:"score_x100"`
	Method string `json:"method"`
	Items  []Item `json:"items"`
	Best   *Item  `json:"best,omitempty"`
	Worst  *Item  `json:"worst,omitempty"`
}

// Points returns the category score as a display string.
func (c Category) Points() string { return Score(c.Score * 100).String() }

// Remedy is what to change to clear a finding, cap or inspection hit: one sentence and the
// sources behind it (SPEC §14 row 3d; internal/rules/remedies.yaml).
type Remedy struct {
	Text    string   `json:"text"`
	Sources []string `json:"sources"`
}

// AppliedCap is a cap from rating guide §4 that fired.
type AppliedCap struct {
	ID       string   `json:"id"`
	Effect   string   `json:"effect"`
	Reason   string   `json:"reason"`
	Sources  []string `json:"sources"`
	Evidence string   `json:"evidence,omitempty"`
	Remedy   *Remedy  `json:"remedy,omitempty"`

	do, phrase string // the remedy's action and the summary clause, for the grade summary
}

// InspectionHit is a certificate-inspection condition that applied.
type InspectionHit struct {
	ID       string   `json:"id"`
	Result   string   `json:"result"`
	Reason   string   `json:"reason"`
	Sources  []string `json:"sources"`
	Evidence string   `json:"evidence,omitempty"`
	Remedy   *Remedy  `json:"remedy,omitempty"`

	do, lead string // the remedy's action and the summary lead
}

// Finding is one classified item (SPEC §9.4 findings table).
type Finding struct {
	Action   int          `json:"action"`
	Category string       `json:"category"`
	Item     string       `json:"item"`
	Status   rules.Status `json:"status"`
	Detail   string       `json:"detail,omitempty"`
	Sources  []string     `json:"sources,omitempty"`
	// Deadlines are the IDs of the policy deadlines that apply (Result.Deadlines, SPEC §9.6).
	Deadlines []string `json:"deadlines,omitempty"`
	// Remedy is set on every finding that is not Pass (Phase 3d); results stored before 3d have none.
	Remedy *Remedy `json:"remedy,omitempty"`

	remedyID, do string // for the grade summary
	// For matching deadlines: the key the finding is about, and its place in the chain (D-152).
	key      string
	position rules.Position
}

// ChecklistItem is one of the six advisory actions (rating guide §6).
type ChecklistItem struct {
	Action   int          `json:"action"`
	Title    string       `json:"title"`
	Status   rules.Status `json:"status"`
	Evidence []string     `json:"evidence,omitempty"`
	POAM     string       `json:"poam,omitempty"`
	Sources  []string     `json:"sources,omitempty"`
	// The parts of the POA&M (action 6), for the portal's "Mitigation plan" section (D-119): the
	// affected items with their status, the proposed path, and the interim option.
	Affected []string `json:"affected,omitempty"`
	Path     []string `json:"path,omitempty"`
	Interim  string   `json:"interim,omitempty"`
}

// Baseline is the grade under the unmodified SSL Labs tables.
type Baseline struct {
	Label string `json:"label"`
	// Caveat is shown with every baseline (D-075).
	Caveat     string          `json:"caveat"`
	Score      Score           `json:"score"`
	Grade      string          `json:"grade"`
	IfTrusted  string          `json:"if_trusted_grade"`
	Categories []Category      `json:"categories"`
	Inspection []InspectionHit `json:"inspection,omitempty"`
	Notes      []string        `json:"notes,omitempty"`
}

// Result is a complete rating.
type Result struct {
	Kind          string  `json:"kind"` // "endpoint" or "certificate"
	Profile       Profile `json:"profile"`
	RatingVersion string  `json:"rating_version"`
	RulesVersion  string  `json:"rules_version"`

	Score      Score      `json:"score"`
	Categories []Category `json:"categories"`
	// ScoreGrade is the letter from Table 1 before caps.
	ScoreGrade string       `json:"score_grade"`
	Caps       []AppliedCap `json:"caps,omitempty"`
	// IfTrustedGrade is the grade after caps and A+, ignoring certificate inspection.
	IfTrustedGrade string          `json:"if_trusted_grade"`
	Inspection     []InspectionHit `json:"inspection,omitempty"`
	// Grade is the final grade shown to the user (may be T, M or F from inspection).
	Grade string `json:"grade"`
	// Summary is one sentence under the grade, built by fixed rules from the grade and the most
	// important findings (plan §6); results stored before Phase 3d have none.
	Summary       string   `json:"summary,omitempty"`
	APlus         bool     `json:"aplus"`
	APlusBlockers []string `json:"aplus_blockers,omitempty"`
	Notes         []string `json:"notes,omitempty"`

	Findings  []Finding       `json:"findings"`
	Checklist []ChecklistItem `json:"checklist"`
	// Deadlines are the policy deadlines that apply to at least one finding, in date order.
	Deadlines []DeadlineView `json:"deadlines,omitempty"`
	Baseline  *Baseline      `json:"baseline,omitempty"`
}

// CapIDs lists the IDs of the caps that fired.
func (r *Result) CapIDs() []string {
	ids := make([]string, 0, len(r.Caps))
	for _, c := range r.Caps {
		ids = append(ids, c.ID)
	}
	return ids
}
