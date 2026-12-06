package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

type tlsFlags struct {
	sni, starttls, hostname string
	caBundles               []string
	checkRevocation         bool
	asOf                    string
	authorized, yes         bool
	concurrency             int
	timeout                 time.Duration
	rate                    float64
}

// maxTargets bounds one run; more targets belong in `quantumssl all --targets` (Phase 5).
const maxTargets = 100

func (a *App) tlsCmd(g *globalFlags) *cobra.Command {
	f := &tlsFlags{}
	cmd := &cobra.Command{
		Use:   "tls <host[:port]>...",
		Short: "Scan and grade TLS endpoints (requires --i-am-authorized)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runTLS(cmd.Context(), g, f, args)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.sni, "sni", "", "server name to send (default: the target host, when it is a name)")
	fl.StringVar(&f.starttls, "starttls", "", "upgrade with STARTTLS first: smtp, imap, pop3, ftp, ldap or postgres")
	fl.StringVar(&f.hostname, "hostname", "", "name to check the certificate against (default: --sni, else the target host)")
	fl.StringArrayVar(&f.caBundles, "ca-bundle", nil, "extra trust anchors (PEM file); repeatable")
	fl.BoolVar(&f.checkRevocation, "check-revocation", false, "check OCSP and CRL (contacts the CA's servers)")
	fl.StringVar(&f.asOf, "as-of", "", asOfUsage)
	fl.BoolVar(&f.authorized, "i-am-authorized", false, "confirm you are authorized to scan these targets (required, SPEC §10)")
	fl.BoolVar(&f.yes, "yes", false, "do not ask for confirmation before scanning")
	fl.IntVar(&f.concurrency, "concurrency", tlsprobe.DefaultConcurrency, "connections at once per target (1-8)")
	fl.DurationVar(&f.timeout, "timeout", tlsprobe.DefaultTimeout, "timeout per connection (1s-2m)")
	fl.Float64Var(&f.rate, "rate", tlsprobe.DefaultRate, "connection attempts per second per target (0.1-50)")
	return cmd
}

// hostnameRE accepts DNS names (labels of letters, digits, '-' and '_').
var hostnameRE = regexp.MustCompile(`^(?i:[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.(?i:[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?))*\.?$`)

func validHostname(h string) bool { return len(h) <= 253 && hostnameRE.MatchString(h) }

// parseTarget reads host[:port], [IPv6]:port or a bare IPv6 address.
func parseTarget(s string, defPort int) (string, int, error) {
	if s == "" || len(s) > 260 {
		return "", 0, errors.New("empty or too long")
	}
	if ip, err := netip.ParseAddr(s); err == nil { // bare IP, including IPv6 without brackets
		return ip.String(), defPort, nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		host, portStr = s, ""
	}
	port := defPort
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", portStr)
		}
		port = p
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), port, nil
	}
	if !validHostname(host) {
		return "", 0, fmt.Errorf("invalid host name %q", host)
	}
	return strings.TrimSuffix(strings.ToLower(host), "."), port, nil
}

func (f *tlsFlags) validate() error {
	switch {
	case !f.authorized:
		return invalid("network scans require --i-am-authorized: scan only systems you are authorized to test (SPEC §10)")
	case f.sni != "" && (!validHostname(f.sni) || isIPLiteral(f.sni)):
		return invalid("--sni %q is not a valid host name", f.sni)
	case f.hostname != "" && !validHostname(f.hostname) && !isIPLiteral(f.hostname):
		return invalid("--hostname %q is not a valid host name or IP address", f.hostname)
	case f.starttls != "" && tlsprobe.StartTLSPorts[f.starttls] == 0:
		return invalid("--starttls %q: want smtp, imap, pop3, ftp, ldap or postgres", f.starttls)
	case f.concurrency < 1 || f.concurrency > 8:
		return invalid("--concurrency must be between 1 and 8")
	case f.timeout < time.Second || f.timeout > 2*time.Minute:
		return invalid("--timeout must be between 1s and 2m")
	case f.rate < 0.1 || f.rate > 50:
		return invalid("--rate must be between 0.1 and 50 connections per second")
	}
	return nil
}

func isIPLiteral(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// confirm prints the targets and asks before scanning, unless --yes (SPEC §10, D-067).
func (a *App) confirm(targets []tlsprobe.Target, yes bool) error {
	fmt.Fprintln(a.Stderr, "quantumssl will connect to:")
	for _, t := range targets {
		fmt.Fprintf(a.Stderr, "  %s\n", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	}
	if yes {
		return nil
	}
	if a.Stdin == nil || a.StdinIsTerminal == nil || !a.StdinIsTerminal() {
		return invalid("no terminal to confirm on: pass --yes to scan without confirmation")
	}
	fmt.Fprint(a.Stderr, "Proceed? [y/N] ")
	line, _ := bufio.NewReader(a.Stdin).ReadString('\n')
	if ans := strings.ToLower(strings.TrimSpace(line)); ans != "y" && ans != "yes" {
		return invalid("scan cancelled")
	}
	return nil
}

func (a *App) runTLS(ctx context.Context, g *globalFlags, f *tlsFlags, args []string) error {
	profile, format, fo, err := a.runSetup(g)
	if err != nil {
		return err
	}
	if err := f.validate(); err != nil {
		return err
	}
	clock, asOf, err := a.assessClock(f.asOf, f.checkRevocation)
	if err != nil {
		return err
	}
	if len(args) > maxTargets {
		return invalid("at most %d targets per run", maxTargets)
	}
	defPort := 443
	if f.starttls != "" {
		defPort = tlsprobe.StartTLSPorts[f.starttls]
	}
	var targets []tlsprobe.Target
	for _, arg := range args {
		host, port, err := parseTarget(arg, defPort)
		if err != nil {
			return invalid("target %q: %v", arg, err)
		}
		targets = append(targets, tlsprobe.Target{Host: host, Port: port, SNI: f.sni, StartTLS: f.starttls})
	}
	if err := a.confirm(targets, f.yes); err != nil {
		return err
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
	opts := tlsprobe.Options{Rules: r, Timeout: f.timeout, Concurrency: f.concurrency, Rate: f.rate, Now: a.Now}
	if a.ProbeOptions != nil {
		a.ProbeOptions(&opts)
	}

	rep := a.newReport(profile, r, engine, clock, asOf)
	eng := &assess.Engine{Rules: r, Rating: engine, Trust: ts}
	var code exitCode
	for _, t := range targets {
		src := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
		scan, err := assess.ProbeTLS(ctx, t, opts)
		if err != nil {
			rep.Items = append(rep.Items, report.ErrorItem(src, err))
			code.worse(ExitScanError)
			continue
		}
		it, res := eng.GradeTLS(ctx, src, scan, profile, assess.Options{
			Hostname: assess.CheckName(f.hostname, f.sni, t.Host), Now: clock, Revocation: a.revocation(f.checkRevocation),
		})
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
