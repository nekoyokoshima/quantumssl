// Package cli implements the quantumssl command line (SPEC §7).
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
	"github.com/nekoyokoshima/quantumssl/internal/version"
)

// Exit codes (SPEC §7.3).
const (
	ExitOK           = 0
	ExitFailOn       = 1
	ExitScanError    = 2
	ExitInvalidInput = 3
)

// App holds the CLI's dependencies so tests can replace them.
type App struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Now            func() time.Time
	IsTerminal     func() bool
	// SystemRoots enables the operating system trust store; tests turn it off.
	SystemRoots bool
	// Stdin and StdinIsTerminal serve the network-scan confirmation prompt (SPEC §10).
	Stdin           io.Reader
	StdinIsTerminal func() bool
	// ProbeOptions, when set, adjusts the TLS probe options (tests inject a dialer).
	ProbeOptions func(*tlsprobe.Options)
	// TrustOptions, when set, adjusts the trust anchors (tests add a root that stands in for
	// one in the operating system store).
	TrustOptions func(*certs.TrustOptions)
	// RevocationClient, when set, makes the --check-revocation requests (tests).
	RevocationClient *http.Client
	// Environ is the process environment, read by serve (QUANTUMSSL_*).
	Environ func() []string
	// Listen, when set, opens serve's listener (tests pass one on a random loopback port).
	Listen func(addr string) (net.Listener, error)
}

// NewApp returns an App wired to the real process environment.
func NewApp(stdout, stderr io.Writer, isTerminal func() bool) *App {
	return &App{
		Stdout: stdout, Stderr: stderr, Getenv: os.Getenv, Environ: os.Environ, Now: time.Now, IsTerminal: isTerminal, SystemRoots: true,
		Stdin:           os.Stdin,
		StdinIsTerminal: func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }, // #nosec G115 -- file descriptors fit in int
	}
}

type globalFlags struct {
	profile, format, out, failOn string
	paper                        string
	noColor                      bool
	paperSize                    report.Paper // parsed by runSetup
}

// renderTimeout bounds report rendering (SPEC §9.6: 30 s).
const renderTimeout = 30 * time.Second

// exitError carries an exit code through cobra.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }

func invalid(format string, a ...any) error {
	return &exitError{code: ExitInvalidInput, err: fmt.Errorf(format, a...)}
}

// Run executes the command line and returns the process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	root := a.rootCmd()
	root.SetArgs(args)
	root.SetOut(a.Stdout)
	root.SetErr(a.Stderr)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.code != ExitFailOn {
			fmt.Fprintln(a.Stderr, "quantumssl:", ee.err)
		}
		return ee.code
	}
	fmt.Fprintln(a.Stderr, "quantumssl:", err)
	return ExitInvalidInput // cobra usage errors (unknown flag, missing argument)
}

func (a *App) rootCmd() *cobra.Command {
	g := &globalFlags{}
	root := &cobra.Command{
		Use:           "quantumssl",
		Short:         "Grade TLS endpoints and certificates against NSA PP-26-4956 (post-quantum readiness)",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := root.PersistentFlags()
	pf.StringVar(&g.profile, "profile", "cnsa2", "policy profile: cnsa2 or nist")
	pf.StringVar(&g.format, "format", "", "output format: text, json, md, html or pdf (default text on a terminal, json when piped)")
	pf.StringVar(&g.paper, "paper", "a4", "page size of html and pdf reports: a4 or letter")
	pf.StringVar(&g.out, "out", "", "also write report.json, report.md, report.txt, report.html and report.pdf to this directory")
	pf.StringVar(&g.failOn, "fail-on", "", "exit 1 when triggered: weak, interim, or grade:<letter>")
	pf.BoolVar(&g.noColor, "no-color", false, "disable colour (NO_COLOR is also honoured)")
	root.AddCommand(a.certCmd(g), a.tlsCmd(g), a.serveCmd(), a.healthcheckCmd(), a.versionCmd())
	return root
}

func (a *App) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version, build and rule-set versions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			r := rules.MustLoad()
			e, err := rating.Default()
			if err != nil {
				return err
			}
			v := version.Get()
			fmt.Fprintf(a.Stdout, "QuantumSSL %s (commit %s, built %s, %s)\nrules %s, rating %s\n",
				v.Version, v.Commit, v.Date, v.GoVersion, r.Version, e.Config().Version)
			return nil
		},
	}
}

type certFlags struct {
	hostname        string
	caBundles       []string
	checkRevocation bool
	asOf            string
}

// asOfUsage is the --as-of help text, shared by cert and tls.
const asOfUsage = "assess as of this RFC 3339 date or date-time (e.g. 2027-03-15 or 2027-03-15T00:00:00Z): certificate validity, rating guide R15 and the deadlines use it"

// parseAsOf reads --as-of: an RFC 3339 full-date (00:00:00 UTC) or date-time.
func parseAsOf(s string) (time.Time, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("--as-of %q: want an RFC 3339 date (2027-03-15) or date-time (2027-03-15T00:00:00Z)", s)
	}
	return t.UTC(), nil
}

// assessClock returns the clock certificate assessments use: --as-of when given, else the app
// clock. The TLS probe always keeps the real clock (connection deadlines).
func (a *App) assessClock(asOf string, checkRevocation bool) (func() time.Time, bool, error) {
	if asOf == "" {
		return a.Now, false, nil
	}
	if checkRevocation {
		return nil, false, invalid("--as-of cannot be combined with --check-revocation: revocation status is only meaningful now")
	}
	t, err := parseAsOf(asOf)
	if err != nil {
		return nil, false, invalid("%v", err)
	}
	return func() time.Time { return t }, true, nil
}

func (a *App) certCmd(g *globalFlags) *cobra.Command {
	f := &certFlags{}
	cmd := &cobra.Command{
		Use:   "cert <file|dir>...",
		Short: "Grade certificate files (PEM, DER, .p7b, and .p12 with QUANTUMSSL_P12_PASSWORD)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runCert(cmd.Context(), g, f, args)
		},
	}
	cmd.Flags().StringVar(&f.hostname, "hostname", "", "check the leaf certificate against this hostname (M grade on mismatch)")
	cmd.Flags().StringArrayVar(&f.caBundles, "ca-bundle", nil, "extra trust anchors (PEM file); repeatable")
	cmd.Flags().BoolVar(&f.checkRevocation, "check-revocation", false, "check OCSP and CRL (contacts the CA's servers)")
	cmd.Flags().StringVar(&f.asOf, "as-of", "", asOfUsage)
	return cmd
}

// failOn is a parsed --fail-on value.
type failOn struct {
	statuses []rules.Status
	grade    string
}

var gradeOrder = []string{"A+", "A", "A-", "B", "C", "D", "E", "F", "M", "T"}

func parseFailOn(s string) (*failOn, error) {
	switch {
	case s == "":
		return nil, nil
	case s == "weak":
		return &failOn{statuses: []rules.Status{rules.Weak}}, nil
	case s == "interim":
		return &failOn{statuses: []rules.Status{rules.Weak, rules.Unknown, rules.PQCNonProfile, rules.Interim}}, nil
	case strings.HasPrefix(s, "grade:"):
		g := strings.ToUpper(strings.TrimPrefix(s, "grade:"))
		if !slices.Contains(gradeOrder[:8], g) {
			return nil, fmt.Errorf("--fail-on grade:%s: want a grade from A+ to F", g)
		}
		return &failOn{grade: g}, nil
	}
	return nil, fmt.Errorf("--fail-on %q: want weak, interim or grade:<letter>", s)
}

func (f *failOn) triggered(res *rating.Result) bool {
	if f == nil || res == nil {
		return false
	}
	if f.grade != "" {
		return slices.Index(gradeOrder, res.Grade) > slices.Index(gradeOrder, f.grade)
	}
	for _, fd := range res.Findings {
		if slices.Contains(f.statuses, fd.Status) {
			return true
		}
	}
	return false
}

var certExt = []string{".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".p12", ".pfx"}

// expand turns arguments into files; directories are walked for certificate extensions.
func expand(args []string) ([]string, error) {
	var files []string
	for _, arg := range args {
		st, err := os.Stat(arg)
		if err != nil {
			return nil, invalid("%s: %v", arg, errors.Unwrap(err))
		}
		if !st.IsDir() {
			files = append(files, arg)
			continue
		}
		err = filepath.WalkDir(arg, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && slices.Contains(certExt, strings.ToLower(filepath.Ext(p))) {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, invalid("%s: %v", arg, err)
		}
	}
	return files, nil
}

// runSetup validates the global flags shared by every grading command.
func (a *App) runSetup(g *globalFlags) (rules.Profile, string, *failOn, error) {
	profile, err := rules.ParseProfile(g.profile)
	if err != nil {
		return "", "", nil, invalid("%v", err)
	}
	format := g.format
	if format == "" {
		format = "json"
		if a.IsTerminal() {
			format = "text"
		}
	}
	if !slices.Contains(report.Formats, format) {
		return "", "", nil, invalid("unknown format %q (want %s)", format, strings.Join(report.Formats, ", "))
	}
	if format == "pdf" && a.IsTerminal() { // G37
		return "", "", nil, invalid("PDF output is binary; redirect it to a file or use --out")
	}
	if g.paperSize, err = report.ParsePaper(g.paper); err != nil {
		return "", "", nil, invalid("--paper: %v", err)
	}
	fo, err := parseFailOn(g.failOn)
	if err != nil {
		return "", "", nil, invalid("%v", err)
	}
	return profile, format, fo, nil
}

// trustStore builds the trust anchors: embedded bundle, system store, and --ca-bundle files.
func (a *App) trustStore(r *rules.Rules, caBundles []string) (*certs.TrustStore, error) {
	trustOpts := certs.TrustOptions{Bundle: true, System: a.SystemRoots}
	for _, p := range caBundles {
		data, err := os.ReadFile(p) // #nosec G304 -- path given by the user on the command line
		if err != nil {
			return nil, invalid("--ca-bundle %s: %v", p, errors.Unwrap(err))
		}
		trustOpts.Extra = append(trustOpts.Extra, certs.ExtraAnchors{Label: "--ca-bundle " + filepath.ToSlash(p), PEM: data})
	}
	if a.TrustOptions != nil {
		a.TrustOptions(&trustOpts)
	}
	ts, err := certs.NewTrustStore(r, trustOpts)
	if err != nil {
		return nil, invalid("%v", err)
	}
	return ts, nil
}

func (a *App) newReport(profile rules.Profile, r *rules.Rules, engine *rating.Engine, clock func() time.Time, asOf bool) *report.Report {
	return &report.Report{
		Tool: "QuantumSSL", Build: version.Get(), Generated: a.Now().UTC(), Profile: profile,
		AssessedAsOf: clock().UTC(), AsOfOverride: asOf,
		RulesVersion: r.Version, RatingVersion: engine.Config().Version, Disclaimer: report.Disclaimer,
	}
}

// finish writes the report and turns the exit code into an error.
func (a *App) finish(g *globalFlags, format string, rep *report.Report, code int) error {
	color := format == "text" && !g.noColor && a.Getenv("NO_COLOR") == "" && a.IsTerminal()
	ctx, cancel := context.WithTimeout(context.Background(), renderTimeout)
	defer cancel()
	if err := report.WriteContext(ctx, a.Stdout, format, rep, report.Options{Color: color, Origin: "CLI", Paper: g.paperSize}); err != nil {
		return &exitError{code: ExitScanError, err: err}
	}
	if g.out != "" {
		if err := writeOut(ctx, g.out, rep, g.paperSize); err != nil {
			return &exitError{code: ExitScanError, err: err}
		}
	}
	if code != ExitOK {
		msg := "one or more inputs could not be processed"
		if code == ExitFailOn {
			msg = "--fail-on " + g.failOn + " triggered"
		}
		return &exitError{code: code, err: errors.New(msg)}
	}
	return nil
}

// exitCode accumulates the exit code. Precedence: invalid input (3) > scan error (2) > fail-on (1).
type exitCode int

func (c *exitCode) worse(n int) {
	if n > int(*c) {
		*c = exitCode(n)
	}
}

func (a *App) runCert(ctx context.Context, g *globalFlags, f *certFlags, args []string) error {
	profile, format, fo, err := a.runSetup(g)
	if err != nil {
		return err
	}
	if len(f.hostname) > 253 {
		return invalid("--hostname is too long")
	}
	clock, asOf, err := a.assessClock(f.asOf, f.checkRevocation)
	if err != nil {
		return err
	}
	files, err := expand(args)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return invalid("no certificate files found in %s", strings.Join(args, ", "))
	}

	r := rules.MustLoad()
	engine, err := rating.Default()
	if err != nil {
		return err
	}
	ts, err := a.trustStore(r, f.caBundles)
	if err != nil {
		return err
	}

	popts := certs.ParseOptions{MaxBytes: certs.CLIMaxBytes, MaxCerts: certs.CLIMaxCerts}
	// The PKCS#12 password comes only from the environment, never a flag (SPEC §8.2).
	if pw := a.Getenv("QUANTUMSSL_P12_PASSWORD"); pw != "" {
		popts.PKCS12Password = &pw
	}

	rep := a.newReport(profile, r, engine, clock, asOf)
	eng := &assess.Engine{Rules: r, Rating: engine, Trust: ts}
	var code exitCode
	for _, path := range files {
		data, err := os.ReadFile(path) // #nosec G304 -- path given by the user on the command line
		if err != nil {
			rep.Items = append(rep.Items, report.ErrorItem(path, err))
			code.worse(ExitInvalidInput)
			continue
		}
		b, err := certs.ParseBytes(filepath.ToSlash(path), data, popts)
		if err != nil {
			rep.Items = append(rep.Items, report.ErrorItem(path, err))
			code.worse(ExitInvalidInput)
			continue
		}
		it, res := eng.GradeCert(ctx, path, b, profile, assess.Options{Hostname: f.hostname, Now: clock, Revocation: a.revocation(f.checkRevocation)})
		rep.Items = append(rep.Items, it)
		if res == nil {
			code.worse(ExitScanError)
			continue
		}
		if fo.triggered(res) {
			code.worse(ExitFailOn)
		}
	}
	return a.finish(g, format, rep, int(code))
}

// writeOut writes every format into dir (G37: report.<ext>, the same names as before plus the HTML
// and PDF reports).
func writeOut(ctx context.Context, dir string, rep *report.Report, paper report.Paper) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for name, format := range map[string]string{"report.json": "json", "report.md": "md", "report.txt": "text",
		"report.html": "html", "report.pdf": "pdf"} {
		var buf bytes.Buffer
		if err := report.WriteContext(ctx, &buf, format, rep, report.Options{Origin: "CLI", Paper: paper}); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), buf.Bytes(), 0o600); err != nil {
			return err
		}
	}
	return nil
}
