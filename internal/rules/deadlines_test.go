package rules_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// TestDeadlines checks every date in deadlines.yaml against the sources it cites
// (docs/references.md §§3, 4 and 6; FAQ pp.17-19 and 24; IR 8547 §4; the P-256 announcements of December 2026).
func TestDeadlines(t *testing.T) {
	t.Parallel()
	r := load(t)
	want := map[string]time.Time{
		"cnssp15-new-acquisitions":      time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		"cnssp15-burned-in-roots":       time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		"cnssp15-phase-out":             time.Date(2030, 12, 31, 0, 0, 0, 0, time.UTC),
		"cnssp15-full-qr":               time.Date(2031, 12, 31, 0, 0, 0, 0, time.UTC),
		"eo14306-tls13":                 time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC),
		"eo14412-pqc-key-establishment": time.Date(2030, 12, 31, 0, 0, 0, 0, time.UTC),
		"eo14412-pqc-signatures":        time.Date(2031, 12, 31, 0, 0, 0, 0, time.UTC),
		"ir8547-112bit":                 time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), // "will be disallowed in 2030" (§4.1.3, D-124)
		"ir8547-sha1":                   time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC), // "after 2030" (Table 8 note 4)
		"ir8547-deprecated":             time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC),
		"ir8547-disallowed":             time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		"apple-p256-issuance":           time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC), // Apple policy 2.1 §1.7.1, §2 note (00:00:00 UTC)
		"windows-p256-roots":            time.Date(2027, 2, 23, 0, 0, 0, 0, time.UTC), // no time of day given (D-152)
		rules.ChromeP256Deadline:        time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC),
	}
	all := r.Deadlines()
	require.Len(t, all, len(want))
	for _, d := range all {
		w, ok := want[d.ID]
		require.True(t, ok, d.ID)
		assert.True(t, w.Equal(d.At()), "%s: %s", d.ID, d.At())
		assert.NotEmpty(t, d.Source, d.ID)
	}
	chrome, ok := r.Deadline(rules.ChromeP256Deadline)
	require.True(t, ok)
	assert.Contains(t, chrome.Note, "may move earlier")
	assert.Contains(t, chrome.Note, `Edge says "by" this date`)
	assert.Contains(t, chrome.Note, "Firefox has announced no date")
	assert.Equal(t, "Chrome, Microsoft Edge and Apple", chrome.Authority)
	assert.Contains(t, chrome.Title, "publicly trusted certificates", "reports on private CAs show this deadline too")
	assert.Equal(t, []string{"CHROME-P256", "EDGE-P256", "APPLE-P256"}, chrome.Source)
	_, ok = r.Deadline("nope")
	assert.False(t, ok)
}

func TestDeadlineSelector(t *testing.T) {
	t.Parallel()
	f := rules.FindingFacts{Profile: nist, Category: "signature", Status: weak, Item: "sha1WithRSAEncryption on CN=x", Key: "RSA 2048", Position: rules.PosLeaf, CapsFired: []string{"R12"}}
	cases := []struct {
		name string
		s    rules.DeadlineSelector
		want bool
	}{
		{"empty matches all", rules.DeadlineSelector{}, true},
		{"profile", rules.DeadlineSelector{Profile: []rules.Profile{cnsa2}}, false},
		{"category", rules.DeadlineSelector{Category: []string{"cipher"}}, false},
		{"status", rules.DeadlineSelector{Status: []rules.Status{interim}}, false},
		{"item, case-insensitive", rules.DeadlineSelector{ItemContains: []string{"SHA1"}}, true},
		{"item missing", rules.DeadlineSelector{ItemContains: []string{"md5"}}, false},
		{"cap fired", rules.DeadlineSelector{WhenCap: []string{"R12"}}, true},
		{"cap not fired", rules.DeadlineSelector{WhenCap: []string{"R15"}}, false},
		{"key", rules.DeadlineSelector{Key: []string{"RSA 2048"}}, true},
		{"another key", rules.DeadlineSelector{Key: []string{"ECDSA P-256"}}, false},
		{"position", rules.DeadlineSelector{Position: []rules.Position{rules.PosLeaf}}, true},
		{"another position", rules.DeadlineSelector{Position: []rules.Position{rules.PosRoot}}, false},
		{"all fields", rules.DeadlineSelector{Profile: []rules.Profile{nist}, Category: []string{"signature"}, Status: []rules.Status{weak}, ItemContains: []string{"sha1"}, WhenCap: []string{"R12"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.s.Matches(f))
		})
	}
	d := rules.Deadline{AppliesTo: []rules.DeadlineSelector{{Category: []string{"cipher"}}, {Category: []string{"signature"}}}}
	assert.True(t, d.Applies(f))
}

// TestLoadDeadlines_RejectsInvalid: the loader enforces the data rules (sources, dates, ids,
// required fields, the R15 entry).
func TestLoadDeadlines_RejectsInvalid(t *testing.T) {
	t.Parallel()
	base, err := os.ReadFile("deadlines.yaml")
	require.NoError(t, err)
	doc := string(base)
	cases := []struct{ name, old, new, want string }{
		{"unknown field", "    display: \"1 January 2027\"\n", "    display: \"1 January 2027\"\n    colour: red\n", "field colour not found"},
		{"bad date", `date: "2030-01-02"`, `date: "2 Jan 2030"`, "want YYYY-MM-DD or RFC 3339"},
		{"unknown source", "source: [FAQ-24-ROOTS]", "source: [NOPE]", `unknown source key "NOPE"`},
		{"no source", "source: [FAQ-24-ROOTS]", "source: []", "no source"},
		{"duplicate id", "id: cnssp15-burned-in-roots", "id: cnssp15-new-acquisitions", "duplicate id"},
		{"missing title", `title: "Federal agencies must support TLS 1.3"`, `title: ""`, "display, title and authority are required"},
		{"unknown profile", "{profile: [cnsa2], status: [INTERIM, PQC_NON_PROFILE, WEAK], category: [root_key]}", "{profile: [nss], category: [root_key]}", `unknown profile "nss"`},
		{"unknown status", "{profile: [cnsa2], status: [INTERIM, PQC_NON_PROFILE, WEAK], category: [root_key]}", "{status: [BAD], category: [root_key]}", `unknown status "BAD"`},
		{"unknown position", "position: [leaf]", "position: [middle]", `unknown position "middle"`},
		{"empty applies_to", "      - {category: [browser_trust]}\n", "      []\n", "applies_to is empty"},
		{"R15 entry missing", "id: chrome-p256-ca-distrust", "id: chrome-other", "chrome-p256-ca-distrust: missing"},
		{"not YAML", "deadlines:", "deadlines: [", "decode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, 1, strings.Count(doc, tc.old), "test setup: %q must occur once", tc.old)
			r, err := rules.Parse(rulesYAML(t))
			require.NoError(t, err)
			err = r.LoadDeadlines([]byte(strings.Replace(doc, tc.old, tc.new, 1)))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
	r, err := rules.Parse(rulesYAML(t))
	require.NoError(t, err)
	require.NoError(t, r.LoadDeadlines(base))
	assert.Len(t, r.Deadlines(), 14)
}

func rulesYAML(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("rules.yaml")
	require.NoError(t, err)
	return b
}
