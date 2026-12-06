package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/cli"
)

// statusesOnly decodes the parts of a result that Phase 3d must not change.
type statusesOnly struct {
	Items []struct {
		Source string `json:"source"`
		Result *struct {
			Grade          string          `json:"grade"`
			IfTrustedGrade string          `json:"if_trusted_grade"`
			ScoreGrade     string          `json:"score_grade"`
			Score          json.RawMessage `json:"score"`
			APlus          bool            `json:"aplus"`
			Caps           []struct {
				ID string `json:"id"`
			} `json:"caps"`
			Inspection []struct {
				ID string `json:"id"`
			} `json:"inspection"`
			Findings []struct {
				Category string `json:"category"`
				Item     string `json:"item"`
				Status   string `json:"status"`
			} `json:"findings"`
		} `json:"result"`
	} `json:"items"`
}

// writeStatuses formats every item of a JSON report the same way internal/rating's snapshot does.
func writeStatuses(t *testing.T, b *strings.Builder, prefix, jsonReport string) {
	t.Helper()
	var s statusesOnly
	require.NoError(t, json.Unmarshal([]byte(jsonReport), &s))
	for _, it := range s.Items {
		require.NotNil(t, it.Result, it.Source)
		r := it.Result
		caps, insp := []string{}, []string{}
		for _, c := range r.Caps {
			caps = append(caps, c.ID)
		}
		for _, h := range r.Inspection {
			insp = append(insp, h.ID)
		}
		fmt.Fprintf(b, "%s %s\n  grade %s, if trusted %s, score %s (%s), A+ %t, caps %v, inspection %v\n",
			prefix, filepath.Base(it.Source), r.Grade, r.IfTrustedGrade, string(r.Score), r.ScoreGrade, r.APlus, caps, insp)
		for _, f := range r.Findings {
			fmt.Fprintf(b, "  %-16s %-16s %q\n", f.Category, f.Status, f.Item)
		}
	}
}

// TestCert_StatusesSnapshot pins every fixture's grade, score, caps, inspection hits and finding
// statuses in both profiles. Written before Phase 3d changed anything; it must stay
// byte-identical through it (plan §9).
func TestCert_StatusesSnapshot(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(fixtures)
	require.NoError(t, err)
	var files []string
	for _, e := range entries {
		if e.Name() != "roots.pem" {
			files = append(files, fx(e.Name()))
		}
	}
	sort.Strings(files)
	var b strings.Builder
	for _, profile := range []string{"cnsa2", "nist"} {
		args := append([]string{"cert", "--profile", profile, "--format", "json", "--ca-bundle", fx("roots.pem")}, files...)
		r := runCLI(t, nil, false, args...)
		require.Equal(t, cli.ExitOK, r.code, r.stderr)
		writeStatuses(t, &b, profile, r.stdout)
	}
	checkGolden(t, "statuses", b.String())
}

// TestCert_Summaries pins every fixture's grade summary in both profiles (Phase 3d plan §6) and
// checks the plan's certificate examples (§6.2 #7 to #10) word for word.
func TestCert_Summaries(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(fixtures)
	require.NoError(t, err)
	var files []string
	for _, e := range entries {
		if e.Name() != "roots.pem" {
			files = append(files, fx(e.Name()))
		}
	}
	sort.Strings(files)
	got := map[string]string{}
	var b strings.Builder
	for _, profile := range []string{"cnsa2", "nist"} {
		args := append([]string{"cert", "--profile", profile, "--format", "json", "--ca-bundle", fx("roots.pem")}, files...)
		r := runCLI(t, nil, false, args...)
		require.Equal(t, cli.ExitOK, r.code, r.stderr)
		var s struct {
			Items []struct {
				Source string `json:"source"`
				Result struct {
					Grade   string `json:"grade"`
					Summary string `json:"summary"`
				} `json:"result"`
			} `json:"items"`
		}
		require.NoError(t, json.Unmarshal([]byte(r.stdout), &s))
		for _, it := range s.Items {
			name := profile + " " + filepath.Base(it.Source)
			got[name] = it.Result.Summary
			fmt.Fprintf(&b, "%s\n  %s %s\n", name, it.Result.Grade, it.Result.Summary)
		}
	}
	checkGolden(t, "summaries", b.String())
	for name, want := range map[string]string{
		"cnsa2 expired.pem":          "Fails because the certificate has expired (C without this); first, renew the certificate.",
		"nist selfsigned.pem":        "Not trusted because the chain does not validate (C without this); first, serve a chain that ends at a trusted root.",
		"nist mldsa87-leaf-only.pem": "Not A+ because the chain's trust could not be determined; first, supply the full chain, or the root as a trust anchor.",
		"nist rsa2048.pem":           "Graded on score: the leaf key is allowed for now but not post-quantum; first, plan to reissue the certificate with ML-DSA.",
		"cnsa2 mldsa87.pem":          "Every key and signature in the chain is ML-DSA-87, and the chain is trusted.",
		"cnsa2 hostile.pem":          "Not trusted because the chain does not validate (C without this); first, serve a chain that ends at a trusted root.",
	} {
		assert.Equal(t, want, got[name], name)
	}
}
