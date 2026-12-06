package rules_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

func remediesYAML(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("remedies.yaml")
	require.NoError(t, err)
	return string(b)
}

// remedyRow is one classification row of a table that produces findings today.
type remedyRow struct {
	table, name string
	entry       rules.Entry
	ctx         map[rules.Context]rules.ByProfile // public_keys rows graded by context
	positional  bool
	pass        func(rules.Profile) bool
}

func findingRows(r *rules.Rules) []remedyRow {
	var out []remedyRow
	pass := func(e rules.Entry) func(rules.Profile) bool {
		return func(p rules.Profile) bool { return e.Status[p] == rules.Pass }
	}
	for _, e := range r.Protocols {
		out = append(out, remedyRow{"protocols", rules.ProtocolName(e.ID), e.Entry, nil, false, pass(e.Entry)})
	}
	for _, e := range r.TLSGroups {
		out = append(out, remedyRow{"tls_groups", e.Name, e.Entry, nil, false, pass(e.Entry)})
	}
	for _, e := range r.TLS12Kex {
		name := e.Kind
		if e.MinBits > 0 {
			name = fmt.Sprintf("%s >= %d", e.Kind, e.MinBits)
		}
		out = append(out, remedyRow{"tls12_key_exchange", name, e.Entry, nil, false, pass(e.Entry)})
	}
	for _, e := range r.Ciphers {
		out = append(out, remedyRow{"ciphers", e.ID, e.Entry, nil, false, pass(e.Entry)})
	}
	for _, e := range r.Hashes {
		out = append(out, remedyRow{"hashes", e.ID, e.Entry, nil, false, pass(e.Entry)})
	}
	for _, e := range r.PublicKeys {
		name := strings.TrimSpace(fmt.Sprintf("%s %s%s", e.Family, e.Param, e.Curve))
		if e.MinBits > 0 {
			name += fmt.Sprintf(" >= %d", e.MinBits)
		}
		p := pass(e.Entry)
		if e.Context != nil {
			ctx := e.Context
			p = func(pr rules.Profile) bool { return ctx[rules.ContextPKI][pr] == rules.Pass }
		}
		out = append(out, remedyRow{"public_keys", name, e.Entry, e.Context, true, p})
	}
	return out
}

// TestRemediesCoverEveryNonPass is SPEC §14 row 3d's "done when": every rule that can produce a
// finding other than Pass has a remedy with at least one source, in each profile, and no Pass
// status has one.
func TestRemediesCoverEveryNonPass(t *testing.T) {
	t.Parallel()
	r := load(t)
	n := 0
	for _, row := range findingRows(r) {
		for _, p := range rules.Profiles {
			id, has := row.entry.Remedy[p]
			where := fmt.Sprintf("%s/%s/%s", row.table, row.name, p)
			if row.pass(p) {
				assert.False(t, has, "%s: Pass names a remedy", where)
				continue
			}
			require.True(t, has, "%s: no remedy", where)
			positions := []rules.Position{rules.PosLeaf}
			if row.positional {
				positions = rules.Positions
			}
			for _, pos := range positions {
				rem, ok := r.Remedy(id, pos, row.name)
				require.True(t, ok, where)
				assert.NotEmpty(t, rem.Sources, where)
				assert.NotContains(t, rem.Text, "{name}", where)
				n++
			}
		}
	}
	assert.Greater(t, n, 150)
	for _, id := range rules.CodeRemedies {
		for _, pos := range rules.Positions {
			rem, ok := r.Remedy(id, pos, "")
			require.True(t, ok, id)
			assert.NotEmpty(t, rem.Sources, id)
		}
	}
}

// actionVerbs are the verbs a remedy may start with (plan §4).
var actionVerbs = []string{"Turn", "Enable", "Offer", "Remove", "Replace", "Use", "Reissue", "Plan", "Move",
	"Put", "Get", "Serve", "Supply", "Check", "Confirm", "Generate", "Renew"}

// avoidWords are the brand voice guide's words to avoid (docs/brand/README.md).
var avoidWords = regexp.MustCompile(`(?i)\b(broken|dangerous|insecure|quantum-proof|quantum-safe|unbreakable|military-grade|hurry|act now|oops)\b`)

// internalRef matches decision and question numbers, repository paths and CLI flags.
var internalRef = regexp.MustCompile(`\bD-\d{3}\b|\bG\d{2}\b|\bQ-\d\b|spec/|docs/|internal/|\.ya?ml\b|(^|\s)--[a-z]`)

// TestRemedyWording checks every wording against plan §4: one sentence starting with a verb, the
// brand voice, no internal references, and the length limits.
func TestRemedyWording(t *testing.T) {
	t.Parallel()
	r := load(t)
	defs := r.RemedyDefs()
	ids := make([]string, 0, len(defs))
	for id := range defs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for i, tx := range defs[id].Texts() {
			where := fmt.Sprintf("%s[%d]", id, i)
			first, _, _ := strings.Cut(tx.Do, " ")
			assert.Contains(t, actionVerbs, first, "%s: %q must start with a verb from the list", where, tx.Do)
			for _, part := range []string{tx.Do, tx.Why} {
				assert.NotContains(t, part, ". ", "%s: one sentence only", where)
				assert.False(t, strings.HasSuffix(part, "."), "%s: the full stop is added when shown", where)
				assert.NotContains(t, part, "!", where)
				assert.NotRegexp(t, avoidWords, part, where)
				assert.NotRegexp(t, internalRef, part, where)
				assert.Equal(t, strings.TrimSpace(part), part, where)
			}
			if tx.Why != "" {
				assert.False(t, unicode.IsUpper([]rune(tx.Why)[0]) && !startsWithName(tx.Why), "%s: the reason continues the sentence: %q", where, tx.Why)
			}
			assert.LessOrEqual(t, len(tx.Do), 110, where)
			assert.LessOrEqual(t, len(tx.Do)+len(tx.Why)+3, 200, where)
		}
	}
	for _, line := range []string{"tls", "pki", "unknown", "interim"} {
		for _, p := range rules.Profiles {
			s := r.PlanText(line, p)
			assert.NotEmpty(t, s)
			assert.NotRegexp(t, internalRef, s)
			assert.NotRegexp(t, avoidWords, s)
		}
	}
}

// startsWithName reports whether a reason starts with a name that keeps its capital letter.
func startsWithName(s string) bool {
	first, _, _ := strings.Cut(s, " ")
	for _, n := range []string{"CNSA", "NIST", "NSA", "QuantumSSL", "SHA-1", "SLH-DSA", "ML-KEM", "RSA", "TLS", "Chrome's", "Chrome", "{name}"} {
		if first == n {
			return true
		}
	}
	return false
}

func TestRemedy_Resolve(t *testing.T) {
	t.Parallel()
	r := load(t)
	got, ok := r.Remedy("grp-remove-curve", rules.PosLeaf, "x25519")
	require.True(t, ok)
	assert.Equal(t, "Remove x25519 from the key exchange list: the advisory does not approve curves other than P-384 and P-521.", got.Text)
	assert.Equal(t, "Remove x25519 from the key exchange list", got.Do)
	assert.Equal(t, []string{"ADV-1", "ADV-2"}, got.Sources)

	got, _ = r.Remedy("proto-off", rules.PosCA, "TLS 1.0")
	assert.Equal(t, "Turn off TLS 1.0.", got.Text, "a remedy without a reason; the position does not matter")

	leaf, _ := r.Remedy("key-rsa-small-cnsa2", rules.PosLeaf, "")
	root, _ := r.Remedy("key-rsa-small-cnsa2", rules.PosRoot, "")
	assert.Equal(t, "Reissue the certificate with a P-384 or RSA 3072 key, and plan ML-DSA-87: CNSA 1.0 needs RSA of at least 3072 bits.", leaf.Text)
	assert.Equal(t, []string{"ADV-T2", "ADV-T1", "ADV-4"}, leaf.Sources, "the entry's sources")
	assert.Equal(t, "Move to a root of trust with an RSA 3072 or P-384 key: the advisory keeps RSA 2048 roots for legacy support only.", root.Text)
	assert.Equal(t, []string{"ADV-3"}, root.Sources, "the position's own sources")

	_, ok = r.Remedy("", rules.PosLeaf, "")
	assert.False(t, ok)
	_, ok = r.Remedy("nope", rules.PosLeaf, "")
	assert.False(t, ok)
}

// TestClassification_Remedies checks that classification carries the remedy and the name that
// fills it, including the Unknown cases and the G65 profile notes.
func TestClassification_Remedies(t *testing.T) {
	t.Parallel()
	r := load(t)
	c := r.Protocol("tls1.0", rules.CNSA2)
	assert.Equal(t, "proto-off", c.Remedy)
	assert.Equal(t, "TLS 1.0", c.Name)
	assert.Empty(t, r.Protocol("tls1.3", rules.CNSA2).Remedy)

	c = r.KeyExchange(algo.KeyExchange{Group: "x25519"}, rules.NIST)
	assert.Equal(t, "grp-replace-nist", c.Remedy)
	assert.Equal(t, "x25519", c.Name)
	assert.Equal(t, "cipher-3des-nist", r.Cipher("3DES-EDE", rules.NIST).Remedy)
	assert.Equal(t, "SHA-1", r.Hash("SHA-1", rules.NIST).Name)

	assert.Equal(t, rules.RemedyUnknownProtocol, r.Protocol("tls9", rules.NIST).Remedy)
	assert.Equal(t, rules.RemedyUnknownGroup, r.KeyExchange(algo.KeyExchange{Group: "nope"}, rules.NIST).Remedy)
	assert.Equal(t, rules.RemedyUnknownCipher, r.Cipher("AEGIS-256", rules.NIST).Remedy)
	assert.Equal(t, rules.RemedyUnknownSignature, r.Hash("BLAKE3", rules.NIST).Remedy)
	assert.Equal(t, rules.RemedyKeyWeak, r.Key(algo.Key{Family: algo.FamilyRSA, Bits: 2048, Weak: true, WeakReason: "ROCA"}, rules.NIST, rules.ContextPKI).Remedy)

	lms := algo.Key{Family: algo.FamilyLMSHSS, Param: "LMS"}
	assert.Equal(t, "key-hashbased-cnsa2", r.Key(lms, rules.CNSA2, rules.ContextPKI).Remedy)
	assert.Empty(t, r.Key(lms, rules.CNSA2, rules.ContextCodeSigning).Remedy, "Pass for code signing: nothing to fix")

	tls12 := r.Protocol("tls1.2", rules.NIST)
	assert.Equal(t, "Agencies must support TLS 1.3 by 2 January 2030 (NIST IR 8547 §4)", tls12.Note)
	assert.True(t, tls12.NoteIsFinal)
	assert.False(t, r.Protocol("tls1.2", rules.CNSA2).NoteIsFinal, "the profile note is NIST's only")
	sha224 := r.Hash("SHA-224", rules.NIST)
	assert.Equal(t, "112-bit collision strength: NIST disallows it in 2030", sha224.Note)
	assert.True(t, sha224.NoteIsFinal)
}

func TestLoadRemedies_RejectsInvalid(t *testing.T) {
	t.Parallel()
	base := remediesYAML(t)
	baseRules := string(rulesYAML(t))
	cases := []struct {
		name, rulesFrom, rulesTo, remFrom, remTo, want string
	}{
		{"non-Pass without remedy", "{id: ssl2,   status: {cnsa2: WEAK, nist: WEAK}, source: [ADV-2], remedy: {cnsa2: proto-off, nist: proto-off}}",
			"{id: ssl2,   status: {cnsa2: WEAK, nist: WEAK}, source: [ADV-2], remedy: {cnsa2: proto-off}}", "", "", "protocols/ssl2: nist is WEAK but has no remedy"},
		{"remedy on Pass", "{id: tls1.3, status: {cnsa2: PASS, nist: PASS}, source: [ADV-2, CNSA-TLS]}",
			"{id: tls1.3, status: {cnsa2: PASS, nist: PASS}, source: [ADV-2, CNSA-TLS], remedy: {nist: proto-off}}", "", "", "nist is Pass but names remedy"},
		{"unknown remedy", "{id: ssl2,   status: {cnsa2: WEAK, nist: WEAK}, source: [ADV-2], remedy: {cnsa2: proto-off,",
			"{id: ssl2,   status: {cnsa2: WEAK, nist: WEAK}, source: [ADV-2], remedy: {cnsa2: nope,", "", "", `unknown remedy "nope"`},
		{"key row needs a key remedy", "remedy: {cnsa2: key-dsa-cnsa2, nist: key-dsa-nist}",
			"remedy: {cnsa2: proto-off, nist: key-dsa-nist}", "", "", "must be a key remedy"},
		{"other rows must not use a key remedy", "{id: ssl2,   status: {cnsa2: WEAK, nist: WEAK}, source: [ADV-2], remedy: {cnsa2: proto-off,",
			"{id: ssl2,   status: {cnsa2: WEAK, nist: WEAK}, source: [ADV-2], remedy: {cnsa2: key-weak,", "", "", "must not be a key remedy"},
		{"{name} where it cannot be filled", "", "", `kex-anon: {do: "Remove the anonymous cipher suites"`, `kex-anon: {do: "Remove the {name} suites"`, "uses {name}"},
		{"{name} in a key remedy", "", "", `leaf: {do: "Generate a new key pair and reissue the certificate"`, `leaf: {do: "Generate a new {name} key pair"`, "not allowed in a key remedy"},
		{"missing position", "", "", `    root: {do: "Replace this root of trust", why: "its key is known to be weak"}` + "\n", "", "needs leaf, ca and root"},
		{"empty do", "", "", `cap-r11: {do: "Replace this root of trust with an RSA 3072 or P-384 root"`, `cap-r11: {do: ""`, "cap-r11: empty do"},
		{"unknown source", "", "", `ci-expired: {do: "Renew the certificate", source: [PRG-2.1, SSL-CI]}`, `ci-expired: {do: "Renew the certificate", source: [NOPE]}`, `unknown source key "NOPE"`},
		{"no source", "", "", `ci-expired: {do: "Renew the certificate", source: [PRG-2.1, SSL-CI]}`, `ci-expired: {do: "Renew the certificate"}`, "remedies/ci-expired: no source"},
		{"unknown field", "", "", `ci-expired: {do: "Renew the certificate",`, `ci-expired: {say: "x", do: "Renew the certificate",`, "field say not found"},
		{"Go-named remedy missing", "", "", "  early-data-off:", "  early-data-gone:", "early-data-off: named in Go but missing"},
		{"plan text missing", "", "", `    text: {cnsa2: "Complete the assessment (some items are Unknown)", nist: "Complete the assessment (some items are Unknown)"}`,
			`    text: {cnsa2: "Complete the assessment (some items are Unknown)"}`, "plan/unknown: no text for profile nist"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rulesDoc, rem := baseRules, base
			if tc.rulesFrom != "" {
				require.Contains(t, rulesDoc, tc.rulesFrom)
				rulesDoc = strings.Replace(rulesDoc, tc.rulesFrom, tc.rulesTo, 1)
			}
			if tc.remFrom != "" {
				require.Contains(t, rem, tc.remFrom)
				rem = strings.Replace(rem, tc.remFrom, tc.remTo, 1)
			}
			r, err := rules.Parse([]byte(rulesDoc))
			require.NoError(t, err)
			err = r.LoadRemedies([]byte(rem))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
	r, err := rules.Parse([]byte(baseRules))
	require.NoError(t, err)
	require.NoError(t, r.LoadRemedies([]byte(base)))
}

// TestRemediesTable renders every remedy as shown, per table row, profile and position, so a
// wording change shows up in one diff (plan §3). Update with
// go test ./internal/rules -run TestRemediesTable -update.
func TestRemediesTable(t *testing.T) {
	t.Parallel()
	r := load(t)
	var b strings.Builder
	show := func(rem rules.Remedy) string {
		return rem.Text + " [" + strings.Join(rem.Sources, ", ") + "]"
	}
	table := ""
	for _, row := range findingRows(r) {
		if row.table != table {
			table = row.table
			fmt.Fprintf(&b, "\n## %s\n", table)
		}
		for _, p := range rules.Profiles {
			id, has := row.entry.Remedy[p]
			if !has {
				continue
			}
			st := row.entry.Status[p]
			if row.ctx != nil {
				st = row.ctx[rules.ContextPKI][p]
			}
			if !row.positional {
				rem, _ := r.Remedy(id, rules.PosLeaf, row.name)
				fmt.Fprintf(&b, "%s | %s | %s | %s\n", row.name, st, p, show(rem))
				continue
			}
			for _, pos := range rules.Positions {
				rem, _ := r.Remedy(id, pos, "")
				fmt.Fprintf(&b, "%s | %s | %s | %s | %s\n", row.name, st, p, pos, show(rem))
			}
		}
	}
	fmt.Fprintf(&b, "\n## named in Go\n")
	for _, id := range rules.CodeRemedies {
		def := r.RemedyDefs()[id]
		if !def.Positional() {
			rem, _ := r.Remedy(id, rules.PosLeaf, "")
			fmt.Fprintf(&b, "%s | %s\n", id, show(rem))
			continue
		}
		for _, pos := range rules.Positions {
			rem, _ := r.Remedy(id, pos, "")
			fmt.Fprintf(&b, "%s | %s | %s\n", id, pos, show(rem))
		}
	}
	fmt.Fprintf(&b, "\n## mitigation plan\n")
	for _, line := range []string{"tls", "pki", "unknown", "interim"} {
		for _, p := range rules.Profiles {
			fmt.Fprintf(&b, "%s | %s | %s\n", line, p, r.PlanText(line, p))
		}
	}
	got := strings.TrimPrefix(b.String(), "\n")
	path := filepath.Join("testdata", "remedies.golden")
	if *update {
		require.NoError(t, os.WriteFile(path, []byte(got), 0o600))
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
	require.NoError(t, err, "go test ./internal/rules -run TestRemediesTable -update")
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Fatalf("remedies.golden mismatch (-want +got):\n%s", diff)
	}
	// Every remedy ID is used by a row or named in Go, except those rating.yaml names (caps and
	// inspection), which internal/rating checks.
	used := map[string]bool{}
	for _, row := range findingRows(r) {
		for _, id := range row.entry.Remedy {
			used[id] = true
		}
	}
	for _, id := range rules.CodeRemedies {
		used[id] = true
	}
	for id := range r.RemedyDefs() {
		if !used[id] {
			assert.True(t, strings.HasPrefix(id, "cap-") || strings.HasPrefix(id, "ci-"), "remedy %s is not used", id)
		}
	}
	assert.True(t, slices.Contains(rules.CodeRemedies, rules.RemedyKeyWeak))
}

// TestNotes_NoGenericInterimClash checks the owner's checkpoint point 1: a row whose note speaks for
// the NIST profile (it names NIST or a NIST publication) and that can be Interim under NIST gives
// that note as its NIST profile note, so the generic Interim note is never appended after it.
func TestNotes_NoGenericInterimClash(t *testing.T) {
	t.Parallel()
	r := load(t)
	nistNote := regexp.MustCompile(`\bNIST\b|SP 800-|IR 8547`)
	for _, row := range findingRows(r) {
		if row.entry.Status[rules.NIST] != rules.Interim {
			continue
		}
		if nistNote.MatchString(row.entry.Note) {
			_, own := row.entry.ProfileNotes[rules.NIST]
			assert.True(t, own, "%s/%s: its NIST note must be a profile note", row.table, row.name)
		}
	}
	for _, g := range []string{"x25519", "x448"} {
		c := r.KeyExchange(algo.KeyExchange{Group: g}, rules.NIST)
		assert.True(t, c.NoteIsFinal, g)
		assert.Contains(t, c.Note, "SP 800-56A Rev. 3 Table 24 does not list Curve25519/Curve448")
		assert.Empty(t, r.KeyExchange(algo.KeyExchange{Group: g}, rules.CNSA2).Note, "the note is NIST's only")
	}
}
