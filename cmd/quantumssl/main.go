// Command quantumssl (QuantumSSL) grades TLS endpoints and certificates against NSA advisory PP-26-4956.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	"github.com/nekoyokoshima/quantumssl/internal/cli"
)

func main() {
	os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr, stdoutIsTerminal))
}

func stdoutIsTerminal() bool {
	return term.IsTerminal(int(os.Stdout.Fd())) // #nosec G115 -- file descriptors fit in int
}

func realMain(args []string, stdout, stderr io.Writer, isTerminal func() bool) int {
	// SIGTERM too, so that `docker stop` shuts serve down gracefully (plan §2).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return cli.NewApp(stdout, stderr, isTerminal).Run(ctx, args)
}
