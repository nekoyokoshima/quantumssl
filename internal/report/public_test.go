package report_test

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
)

var internalRef = regexp.MustCompile(`spec/|docs/|DECISIONS|\bD-\d{3}\b|\bQ-\d+\b|rating guide|go\.sum|golang\.org/|github\.com/|_over_|min_of_`)

// citedGuides are the guides as pages and reports cite them; they are not internal references
// (owner's first-look review, 6 December 2026).
var citedGuides = strings.NewReplacer("QuantumSSL rating guide", "", "SSL Labs rating guide", "")

// internalRefsIn lists up to n internal references in s.
func internalRefsIn(s string, n int) []string {
	return internalRef.FindAllString(citedGuides.Replace(strings.Join(strings.Fields(s), " ")), n)
}

func TestPublicText(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Warning: Chrome's distrust (R15) covers only chains to Chrome Root Store roots; other clients may follow (DECISIONS D-083).": "Warning: Chrome's distrust (R15) covers only chains to Chrome Root Store roots; other clients may follow.",
		"Chrome blocks certificates whose chain to a Chrome Root Store root relies on an ECDSA P-256 CA key (rating guide R15)":       "Chrome blocks certificates whose chain to a Chrome Root Store root relies on an ECDSA P-256 CA key",
		"D-012. NIST-approved, deprecated after 2030, disallowed after 2035 (NIST IR 8547).":                                          "NIST-approved, deprecated after 2030, disallowed after 2035 (NIST IR 8547).",
		"D-012: advisory §1 tolerates P-521; Table II and RFC 9151 name P-384 only.":                                                  "advisory §1 tolerates P-521; Table II and RFC 9151 name P-384 only.",
		"Not NIST-approved (IR 8547 Tables 6-7); Q-6":                                                                                 "Not NIST-approved (IR 8547 Tables 6-7)",
		"SP 800-186 recommends the curve. Kept INTERIM by decision (D-052)":                                                           "SP 800-186 recommends the curve. Kept INTERIM by decision",
		"reported only, not a cap for certificate uploads (rating guide §5)":                                                          "reported only, not a cap for certificate uploads",
		"Advisory output only. This is not a compliance certification. Graded against NSA PP-26-4956 using spec/pqc-rating-guide.md.": "Advisory output only. This is not a compliance certification. Graded against NSA PP-26-4956.",
		"Chain validates to CN=D-123 Corp (D-123 Corp)":                                                                               "Chain validates to CN=D-123 Corp (D-123 Corp)",
	}
	for in, want := range cases {
		assert.Equal(t, want, report.PublicText(in), in)
	}
	assert.Equal(t, []string{"NSA PP-26-4956 §5", "RFC 10024", "CNSA 2.0 FAQ v2.2 p.24", "draft-becker-cnsa2-tls-profile-06"},
		report.PublicSources([]string{"spec/pqc-rating-guide.md §4", "NSA PP-26-4956 §5", "docs/DECISIONS.md (entry named in the note)",
			"RFC 10024", "D-040", "CNSA 2.0 FAQ v2.2 p.24", "spec/ssl-rating-guide.md, Certificate Inspection", "draft-becker-cnsa2-tls-profile-06"}))
}

// Every report the CLI writes for the certificate fixtures, both profiles, is free of internal
// references once filtered, while certificate data is untouched.
func TestPublicJSON_Fixtures(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("runs the CLI")
	}
	dir := "../certs/testdata/certs"
	ents, err := os.ReadDir(dir)
	require.NoError(t, err)
	var files []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".pem") {
			files = append(files, dir+"/"+e.Name())
		}
	}
	for _, profile := range []string{"cnsa2", "nist"} {
		args := append([]string{"run", "../../cmd/quantumssl", "cert", "--profile", profile, "--format", "json", "--ca-bundle", dir + "/roots.pem"}, files...)
		out, _ := exec.Command("go", args...).Output() // #nosec G204 -- fixed test command
		require.NotEmpty(t, out)
		require.Regexp(t, internalRef, string(out), "the raw report has internal references")
		pub, err := report.PublicJSON(out)
		require.NoError(t, err)
		if m := internalRefsIn(string(pub), 5); m != nil {
			t.Fatalf("%s: internal references left: %v", profile, m)
		}
		assert.Contains(t, string(pub), `"sha256"`)
		assert.Contains(t, string(pub), "NSA PP-26-4956")
		assert.Contains(t, string(pub), "lowest of leaf key and weakest signature", "the scoring method in words")
	}
}
