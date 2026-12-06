//go:build integration

package cli_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/cli"
	"github.com/nekoyokoshima/quantumssl/internal/report"
)

// SPEC §11 testenv table (rows 1-7) plus S8-S11, both profiles (DECISIONS D-073). Expected
// values are the hand calculations shown to the project owner before Phase 2, checked against
// the rating engine. Run with the testenv up:
//
//	make testenv-up && go test -tags integration ./internal/cli
//
// S5 (SSL 3.0) runs only when the local-only "legacy" compose profile is up.

type gradeWant struct {
	grade, score string
	caps         []string
	inspection   []string
}

var testenvGrades = []struct {
	name   string
	port   int
	legacy bool
	cnsa2  gradeWant
	nist   gradeWant
}{
	{"S1 TLS 1.3, SecP384r1MLKEM1024, RSA 3072", 44301, false, gradeWant{"A", "89", nil, nil}, gradeWant{"A", "92", nil, nil}},
	{"S2 X25519MLKEM768 + x25519, P-384", 44302, false, gradeWant{"A-", "80", []string{"R7", "R8"}, nil}, gradeWant{"A-", "86", []string{"R7"}, nil}},
	{"S3 TLS 1.2 + 1.3, x25519 + P-256, RSA 2048", 44303, false, gradeWant{"C", "62.5", []string{"R6"}, nil}, gradeWant{"B", "75", []string{"R6"}, nil}},
	{"S4 TLS 1.0 enabled", 44304, false, gradeWant{"C", "72", []string{"R3", "R7"}, nil}, gradeWant{"C", "76", []string{"R3", "R7"}, nil}},
	{"S5 SSL 3.0 enabled", 44305, true, gradeWant{"F", "52.5", []string{"R1", "R3", "R6", "R12"}, nil}, gradeWant{"F", "65", []string{"R1", "R3", "R6", "R12"}, nil}},
	{"S6 expired certificate", 44306, false, gradeWant{"F", "89", nil, []string{"CI-EXPIRED"}}, gradeWant{"F", "92", nil, []string{"CI-EXPIRED"}}},
	{"S7 self-signed certificate", 44307, false, gradeWant{"T", "89", nil, []string{"CI-UNTRUSTED"}}, gradeWant{"T", "92", nil, []string{"CI-UNTRUSTED"}}},
	{"S8 CNSA 2.0 TLS profile", 44308, false, gradeWant{"A+", "100", nil, nil}, gradeWant{"A+", "100", nil, nil}},
	{"S9 DHE RFC 5114 (IKE group 24)", 44309, false, gradeWant{"C", "63", []string{"R5", "R6", "R12"}, nil}, gradeWant{"C", "63", []string{"R5", "R6", "R12"}, nil}},
	{"S10 0-RTT early data", 44310, false, gradeWant{"A-", "89", []string{"R14"}, nil}, gradeWant{"A-", "92", []string{"R14"}, nil}},
	{"S11 no revocation URL", 44311, false, gradeWant{"A-", "89", []string{"R13"}, nil}, gradeWant{"A-", "92", []string{"R13"}, nil}},
	// Phase 2.5. S12's root is a private anchor (--ca-bundle): R15 never caps it (D-083).
	{"S12 P-256 intermediate, private anchor", 44312, false, gradeWant{"B", "85", []string{"R9"}, nil}, gradeWant{"A", "92", nil, nil}},
	{"S13 ML-DSA-87 + RSA 3072 certificates", 44313, false, gradeWant{"A+", "100", nil, nil}, gradeWant{"A+", "100", nil, nil}},
}

// TestTestenvPhase25 checks S12 on both sides of 15 March 2027 (--as-of) and S13's chains
// (D-070, D-083, D-085).
func TestTestenvPhase25(t *testing.T) {
	roots := filepath.Join("..", "..", "testenv", "pki", "roots.pem")
	scan := func(t *testing.T, port int, profile string, extra ...string) *report.Item {
		t.Helper()
		addr := fmt.Sprintf("127.0.0.1:%d", port) // loopback only (spec/TESTING.md §6)
		var out, errb bytes.Buffer
		app := &cli.App{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }, Now: time.Now, IsTerminal: func() bool { return false }}
		args := append([]string{"tls", "--i-am-authorized", "--yes", "--rate", "50", "--ca-bundle", roots, "--format", "json", "--profile", profile}, extra...)
		code := app.Run(context.Background(), append(args, addr))
		require.Equal(t, cli.ExitOK, code, errb.String())
		rep := decode(t, out.String())
		require.NotNil(t, rep.Items[0].Result, rep.Items[0].Error)
		return &rep.Items[0]
	}
	t.Run("S12 before and after 15 March 2027", func(t *testing.T) {
		for _, asOf := range []string{"2027-03-14T23:59:59Z", "2027-03-15T00:00:00Z", "2027-03-16"} {
			for profile, grade := range map[string]string{"cnsa2": "B", "nist": "A"} {
				it := scan(t, 44312, profile, "--as-of", asOf)
				res := it.Result
				require.Equal(t, grade, res.Grade, asOf+" "+profile)
				require.NotContains(t, res.CapIDs(), "R15")
				require.Empty(t, res.Inspection)
				var browser []string
				for _, f := range res.Findings {
					if f.Category == "browser_trust" {
						browser = append(browser, f.Item)
					}
				}
				require.Len(t, browser, 1)
				require.Contains(t, strings.Join(res.Notes, " "), "Note: an ECDSA P-256 CA key")
			}
		}
	})
	t.Run("S13 chains per client", func(t *testing.T) {
		it := scan(t, 44313, "cnsa2")
		require.Equal(t, "ml-dsa", it.ChainKind)
		require.Contains(t, it.Chain[0].Key, "ML-DSA-87")
		var kinds []string
		for _, sc := range it.AlsoServed {
			kinds = append(kinds, sc.Kind+"/"+sc.SameAs)
			if sc.Kind == "classical" {
				require.Contains(t, sc.Chain[0].Key, "RSA 3072", "a client without ML-DSA gets the RSA chain")
			}
		}
		require.Equal(t, []string{"browser/ml-dsa", "classical/"}, kinds)
		it = scan(t, 44313, "nist")
		require.Equal(t, "browser", it.ChainKind)
		require.Contains(t, it.Chain[0].Key, "ML-DSA-87", "Chrome lists ML-DSA first")
	})
}

func TestTestenvGrades(t *testing.T) {
	roots := filepath.Join("..", "..", "testenv", "pki", "roots.pem")
	for _, s := range testenvGrades {
		addr := fmt.Sprintf("127.0.0.1:%d", s.port) // loopback only (spec/TESTING.md §6)
		t.Run(s.name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				if s.legacy {
					t.Skip("legacy profile not up (docker compose -f testenv/docker-compose.yml --profile legacy up -d)")
				}
				t.Fatalf("%s is not up: make testenv-up", addr)
			}
			_ = c.Close()
			for profile, want := range map[string]gradeWant{"cnsa2": s.cnsa2, "nist": s.nist} {
				var out, errb bytes.Buffer
				app := &cli.App{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }, Now: time.Now, IsTerminal: func() bool { return false }}
				code := app.Run(context.Background(), []string{"tls", "--i-am-authorized", "--yes", "--rate", "50", "--ca-bundle", roots, "--format", "json", "--profile", profile, addr})
				require.Contains(t, []int{cli.ExitOK}, code, errb.String())
				rep := decode(t, out.String())
				res := rep.Items[0].Result
				require.NotNil(t, res, rep.Items[0].Error)
				require.Equal(t, want.grade, res.Grade, profile)
				require.Equal(t, want.score, res.Score.String(), profile)
				require.ElementsMatch(t, want.caps, res.CapIDs(), profile)
				var insp []string
				for _, h := range res.Inspection {
					insp = append(insp, h.ID)
				}
				require.ElementsMatch(t, want.inspection, insp, profile)
			}
		})
	}
}

// TestTestenvStatuses pins every testenv server's grade, score, caps, inspection hits and finding
// statuses in both profiles (S5 is left out: it runs only with the local legacy profile). Written
// before Phase 3d changed anything; it must stay byte-identical through it (plan §9).
//
//	go test -tags integration ./internal/cli -run TestTestenvStatuses -update
func TestTestenvStatuses(t *testing.T) {
	roots := filepath.Join("..", "..", "testenv", "pki", "roots.pem")
	var b strings.Builder
	for _, s := range testenvGrades {
		if s.legacy {
			continue
		}
		addr := fmt.Sprintf("127.0.0.1:%d", s.port) // loopback only (spec/TESTING.md §6)
		for _, profile := range []string{"cnsa2", "nist"} {
			var out, errb bytes.Buffer
			app := &cli.App{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }, Now: time.Now, IsTerminal: func() bool { return false }}
			code := app.Run(context.Background(), []string{"tls", "--i-am-authorized", "--yes", "--rate", "50", "--ca-bundle", roots, "--format", "json", "--profile", profile, addr})
			require.Equal(t, cli.ExitOK, code, errb.String())
			writeStatuses(t, &b, profile+" "+strings.SplitN(s.name, " ", 2)[0], out.String())
		}
	}
	checkGolden(t, "testenv_statuses", b.String())
}

// TestTestenvSummaries pins every testenv server's grade summary in both profiles and checks the
// plan's TLS examples (Phase 3d plan §6.2 #1 to #5; #6, S5, runs only with the legacy profile and
// is checked on the worked example 7.6 in internal/rating).
func TestTestenvSummaries(t *testing.T) {
	roots := filepath.Join("..", "..", "testenv", "pki", "roots.pem")
	got := map[string]string{}
	var b strings.Builder
	for _, s := range testenvGrades {
		if s.legacy {
			continue
		}
		addr := fmt.Sprintf("127.0.0.1:%d", s.port) // loopback only (spec/TESTING.md §6)
		id := strings.SplitN(s.name, " ", 2)[0]
		for _, profile := range []string{"cnsa2", "nist"} {
			var out, errb bytes.Buffer
			app := &cli.App{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }, Now: time.Now, IsTerminal: func() bool { return false }}
			code := app.Run(context.Background(), []string{"tls", "--i-am-authorized", "--yes", "--rate", "50", "--ca-bundle", roots, "--format", "json", "--profile", profile, addr})
			require.Equal(t, cli.ExitOK, code, errb.String())
			res := decode(t, out.String()).Items[0].Result
			require.NotNil(t, res)
			got[profile+" "+id] = res.Summary
			fmt.Fprintf(&b, "%s %s\n  %s %s\n", profile, id, res.Grade, res.Summary)
		}
	}
	checkGolden(t, "testenv_summaries", b.String())
	for name, want := range map[string]string{
		"cnsa2 S8": "Matches the CNSA 2.0 TLS profile in every point QuantumSSL checks: TLS 1.3, MLKEM1024, AES-256-GCM and ML-DSA-87 only.",
		"cnsa2 S1": "Not A+ because a key exchange group other than MLKEM1024 is accepted; first, offer MLKEM1024 too.",
		"cnsa2 S2": "Held at A- because classical-only key exchange is still accepted next to post-quantum; first, remove the classical-only key exchange groups.",
		"cnsa2 S3": "Graded on score: no post-quantum key exchange is accepted; first, enable MLKEM1024 key exchange in TLS 1.3.",
		"nist S3":  "Graded on score: no post-quantum key exchange is accepted; first, enable post-quantum key exchange in TLS 1.3, such as X25519MLKEM768.",
	} {
		require.Equal(t, want, got[name], name)
	}
}
