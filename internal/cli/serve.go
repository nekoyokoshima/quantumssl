package cli

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/spf13/cobra"

	"github.com/nekoyokoshima/quantumssl/internal/server"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// shutdownGrace is how long running scans and open requests get at shutdown (plan §4).
const shutdownGrace = 30 * time.Second

// serveCmd is `quantumssl serve` (plan §2, SPEC §7.1): the web portal. Configuration comes from
// QUANTUMSSL_* environment variables; the flags override the listen address and data directory
// (G13). Secrets come only from the environment.
func (a *App) serveCmd() *cobra.Command {
	var o server.Overrides
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the web portal (configured by QUANTUMSSL_* environment variables)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runServe(cmd.Context(), o)
		},
	}
	cmd.Flags().StringVar(&o.Listen, "listen", "", "listen address, e.g. 127.0.0.1:8080 (overrides QUANTUMSSL_LISTEN)")
	cmd.Flags().StringVar(&o.DataDir, "data", "", "data directory (overrides QUANTUMSSL_DATA_DIR)")
	return cmd
}

func (a *App) runServe(ctx context.Context, o server.Overrides) error {
	log := slog.New(slog.NewJSONHandler(a.Stderr, nil))
	environ := a.Environ
	if environ == nil {
		return invalid("serve: no environment")
	}
	cfg, warnings, err := server.LoadConfig(environ(), o)
	for _, w := range warnings {
		log.Warn(w)
	}
	if err != nil {
		return invalid("%v", err)
	}
	log.Info("configuration", "config", cfg)
	db, err := store.Open(ctx, cfg.DataDir, store.Options{})
	if err != nil {
		return &exitError{code: ExitScanError, err: err}
	}
	defer db.Close()
	start := time.Now()
	switch ran, err := db.CompactOnce(ctx); {
	case err != nil: // not a reason to stay down: the next start tries again
		log.Warn("the database file could not be compacted; data deleted by an earlier version may still be in it", "err", err)
	case ran:
		log.Info("database file compacted once, to clear data deleted by earlier versions", "duration_ms", time.Since(start).Milliseconds())
	}
	srv, err := server.New(cfg, db, server.Options{Logger: log})
	if err != nil {
		return &exitError{code: ExitScanError, err: err}
	}
	if err := srv.Start(ctx); err != nil {
		return &exitError{code: ExitScanError, err: err}
	}
	listen := a.Listen
	if listen == nil {
		listen = func(addr string) (net.Listener, error) { return net.Listen("tcp", addr) }
	}
	ln, err := listen(cfg.Listen)
	if err != nil {
		srv.Shutdown(context.Background())
		return &exitError{code: ExitScanError, err: err}
	}
	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	srv.AuditStart()
	log.Info("listening", "addr", ln.Addr().String())
	served := make(chan error, 1)
	go func() { served <- hs.Serve(ln) }()
	select {
	case err := <-served:
		srv.Shutdown(context.Background())
		return &exitError{code: ExitScanError, err: err}
	case <-ctx.Done():
	}
	// SIGINT or SIGTERM: stop accepting, mark /readyz draining, give running scans the grace
	// period, then cancel them (plan §4 "Shutdown").
	log.Info("shutting down")
	srv.SetDraining()
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		log.Warn("http shutdown", "err", err)
	}
	srv.Shutdown(sctx)
	log.Info("stopped")
	return nil
}
