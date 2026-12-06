package rating_test

// Phase 3d security review (review 6): properties of the grade summary and the remedies the
// engine attaches that hold, kept as tests so they stay true.

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// review6InternalRef is what public mode must not show (internal/server internalRefRE, D-099),
// plus CLI flags; the guides cited by name are removed before matching, as there.
var review6InternalRef = regexp.MustCompile(`spec/|docs/|DECISIONS|\bD-\d{3}\b|\bQ-\d+\b|rating guide|go\.sum|golang\.org/|github\.com/|_over_|min_of_|day\(s\)|(^|\s)--[a-z]`)

func review6Refs(s string) []string {
	s = strings.NewReplacer("QuantumSSL rating guide", "", "SSL Labs rating guide", "").Replace(s)
	return review6InternalRef.FindAllString(s, -1)
}

// Every phrase the summary can be built from (rating.yaml summary section, the caps' and the
// inspection rows' summary phrases and their profile overrides, the A+ requirement phrases that
// also form the report's A+ line) and every source text a cap or inspection remedy cites is free
// of internal references. Public mode does not filter the "summary" field (R6-I1), so the data
// must stay clean.
func TestReview6Props_SummaryDataNoInternalReferences(t *testing.T) {
	t.Parallel()
	e := engine(t)
	cfg, r := e.Config(), e.Rules()
	var phrases []string
	s := cfg.Summary
	for _, p := range rules.Profiles {
		phrases = append(phrases, s.APlus.Endpoint[p], s.APlus.Certificate[p])
		for _, m := range s.Requirements {
			phrases = append(phrases, m[p])
		}
		for _, m := range s.StatusPhrases {
			phrases = append(phrases, m[p])
		}
	}
	for _, v := range s.Subjects {
		phrases = append(phrases, v)
	}
	for _, v := range s.Issues {
		phrases = append(phrases, v)
	}
	remedyIDs := map[string]bool{}
	for _, c := range cfg.Caps {
		phrases = append(phrases, c.Summary)
		for _, o := range c.ProfileOverrides {
			phrases = append(phrases, o.Summary)
		}
		for _, id := range c.Remedy {
			remedyIDs[id] = true
		}
	}
	for _, c := range cfg.CertInspection {
		phrases = append(phrases, c.Summary)
		for _, id := range c.Remedy {
			remedyIDs[id] = true
		}
	}
	require.Greater(t, len(phrases), 50)
	for _, ph := range phrases {
		assert.Empty(t, review6Refs(ph), "%q", ph)
	}
	for id := range remedyIDs {
		for _, pos := range rules.Positions {
			rem, ok := r.Remedy(id, pos, "")
			require.True(t, ok, id)
			assert.Empty(t, review6Refs(rem.Text), id)
			for _, k := range rem.Sources {
				txt, ok := cfg.Sources[k]
				if !ok {
					txt = r.SourceText(k)
				}
				assert.Empty(t, review6Refs(txt), "%s: %s", id, k)
			}
		}
	}
	for _, k := range s.Source {
		assert.Empty(t, review6Refs(cfg.Sources[k]+r.SourceText(k)), k)
	}
}

// The remedies of caps and inspection rows fill no {name} (the engine passes an empty name).
func TestReview6Props_CapRemediesFillNoName(t *testing.T) {
	t.Parallel()
	e := engine(t)
	cfg, r := e.Config(), e.Rules()
	check := func(where string, m map[rules.Profile]string) {
		for _, p := range rules.Profiles {
			rem, ok := r.Remedy(m[p], rules.PosLeaf, "NAMEMARK")
			require.True(t, ok, where)
			assert.NotContains(t, rem.Text, "NAMEMARK", "%s/%s", where, p)
		}
	}
	for _, c := range cfg.Caps {
		check("caps/"+c.ID, c.Remedy)
	}
	for _, c := range cfg.CertInspection {
		check("cert_inspection/"+c.ID, c.Remedy)
	}
}

// Names a server reports (protocols, groups, ciphers, key exchanges) and certificate text
// (subjects, trust details, signature names) never reach the summary or a remedy, even when they
// are the items the summary is about: unknown items get the fixed "unknown-*" wording.
func TestReview6Props_ServerValuesNeverInSummaryOrRemedies(t *testing.T) {
	t.Parallel()
	const evil = "EVIL<script>|[x](javascript:y)\u202e"
	ce := chain(rsaKey(2048), algo.Key{Family: algo.Family(evil)}, rsaKey(2048), sigRSA("SHA-1"))
	ce.LeafSubject, ce.RootSubject, ce.TrustAnchor, ce.TrustDetail = evil, evil, evil, evil
	ce.IntermediateSubjects = []string{evil}
	ce.Trust = rating.Unverifiable
	ce.Signatures = append(ce.Signatures, rating.SignatureEvidence{Subject: evil,
		Signature: algo.Signature{Name: evil, Family: algo.FamilyUnknown}})
	eps := []rating.Endpoint{
		{Protocols: []string{evil}, KeyExchanges: groups(evil), Ciphers: []string{evil}, EarlyData: algo.Unknown, Cert: ce},
		{Protocols: []string{algo.TLS13, evil}, KeyExchanges: append(groups("MLKEM1024", evil), algo.KeyExchange{Kind: evil}),
			Ciphers: []string{"AES-256-GCM", evil}, EarlyData: algo.Yes, Cert: ce},
	}
	n := 0
	for _, ep := range eps {
		for _, p := range []rating.Profile{cnsa2, nist} {
			res := rate(t, ep, p)
			texts := []string{res.Summary}
			texts = append(texts, res.APlusBlockers...)
			for _, f := range res.Findings {
				if f.Remedy != nil {
					texts = append(texts, f.Remedy.Text)
					texts = append(texts, f.Remedy.Sources...)
					n++
				}
			}
			for _, c := range res.Caps {
				if c.Remedy != nil {
					texts = append(texts, c.Remedy.Text)
				}
			}
			for _, h := range res.Inspection {
				if h.Remedy != nil {
					texts = append(texts, h.Remedy.Text)
				}
			}
			for _, txt := range texts {
				assert.NotContains(t, txt, "EVIL", "%s: %q", p, txt)
				assert.NotContains(t, txt, "{name}", p)
			}
			for _, note := range res.Notes {
				if strings.HasPrefix(note, "Not assessed: whether ") {
					assert.NotContains(t, note, "EVIL", "the cap's phrase, never the evidence")
				}
			}
		}
	}
	assert.Greater(t, n, 10)
}
