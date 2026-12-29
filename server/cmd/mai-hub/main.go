// mai-hub ist der selbst gehostete Sync-Server der Mai-Apps.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mai-space/app-hub/server/internal/api"
	"github.com/mai-space/app-hub/server/internal/config"
	"github.com/mai-space/app-hub/server/internal/store"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version":
			fmt.Println(api.Version)
			return
		case "healthcheck":
			// Für den Docker-HEALTHCHECK im distroless-Image (ohne curl).
			os.Exit(healthcheck())
		}
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("Server beendet", "err", err)
		os.Exit(1)
	}
}

func healthcheck() int {
	addr := os.Getenv("HUB_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1" + port(addr) + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func port(addr string) string {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[i:]
		}
	}
	return ":" + addr
}

func run(log *slog.Logger) error {
	cfg, err := config.FromEnv(nil)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "hub.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	setup := ""
	if n, err := st.CountUsers(ctx); err != nil {
		return err
	} else if n == 0 {
		setup = cfg.SetupCode
		if setup == "" {
			setup = api.NewSetupCode()
		}
		log.Warn("Noch kein Konto. Erstes Konto mit diesem Einrichtungscode anlegen (wird Server-Admin)", "setup_code", setup)
	}
	srv, err := api.New(api.Options{Config: cfg, Store: st, Logger: log, SetupCode: setup})
	if err != nil {
		return err
	}
	go srv.Maintenance(ctx)

	hs := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("mai-hub läuft", "addr", cfg.Addr, "version", api.Version, "ai", cfg.AIEnabled, "registration", cfg.Registration)
		errc <- hs.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(shut)
}
