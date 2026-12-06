package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// healthTimeout is the whole check; Docker's own timeout in the image is longer.
const healthTimeout = 3 * time.Second

// healthcheckCmd is `quantumssl healthcheck` (docs/plans/phase-4.md §8.2, G84): the container
// image's health check, since the image has no shell or curl. It asks /healthz of the portal in the
// same container, on loopback and the port of QUANTUMSSL_LISTEN. It takes no target, so it cannot
// be used to reach anything else. Exit code 0 is healthy, 1 is not (Docker reserves 2).
func (a *App) healthcheckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "healthcheck",
		Short: "Check that the portal on this machine answers (for the container image)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			listen := ""
			if a.Environ != nil {
				for _, kv := range a.Environ() {
					if v, ok := strings.CutPrefix(kv, "QUANTUMSSL_LISTEN="); ok {
						listen = v
					}
				}
			}
			addr, err := healthAddr(listen)
			if err == nil {
				err = checkHealth(cmd.Context(), addr)
			}
			if err != nil {
				// Run prints no message for this exit code (it is --fail-on's); Docker keeps this one
				// in the container's health log.
				err = fmt.Errorf("not healthy: %w", err)
				fmt.Fprintln(a.Stderr, "quantumssl:", err)
				return &exitError{code: ExitFailOn, err: err}
			}
			return nil
		},
	}
}

// healthAddr is the loopback address of a portal that listens on listen (empty: the default).
func healthAddr(listen string) (string, error) {
	if listen == "" {
		listen = ":8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || n == 0 {
		return "", errors.New("QUANTUMSSL_LISTEN is not an address such as :8080")
	}
	if host == "" || host == "localhost" {
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	ip, err := netip.ParseAddr(host)
	switch {
	case err == nil && ip.Unmap().IsLoopback():
		return net.JoinHostPort(host, port), nil
	case err == nil && ip.IsUnspecified(): // 0.0.0.0, or [::], which takes IPv4 too
		return net.JoinHostPort("127.0.0.1", port), nil
	}
	return "", errors.New("the portal does not listen on loopback (QUANTUMSSL_LISTEN)")
}

// checkHealth asks /healthz: no proxy, no redirects, and a short time limit.
func checkHealth(ctx context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil)
	if err != nil {
		return err
	}
	c := http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		return fmt.Errorf("/healthz answered %d", resp.StatusCode)
	}
	return nil
}
