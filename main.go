package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/db"
	"github.com/platinumpizza29/dropzone-server/internal/handlers"
	"github.com/platinumpizza29/dropzone-server/internal/services"
	"github.com/platinumpizza29/dropzone-server/internal/storage"
)

func main() {
	// .env is optional: in production, real environment variables are used.
	if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Error("failed to load .env", "err", err)
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		slog.Error("config", "err", err)
		os.Exit(1)
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: parseLevel(cfg.LogLevel)})))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		slog.Error("database", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if cfg.RunMigrations {
		if err := db.Migrate(pool); err != nil {
			slog.Error("migrations", "err", err)
			os.Exit(1)
		}
	}

	authSvc, err := services.NewAuthService(pool, cfg.Auth)
	if err != nil {
		slog.Error("auth service", "err", err)
		os.Exit(1)
	}

	var store *storage.R2
	if cfg.R2.Enabled() {
		store = storage.NewR2(cfg.R2)
	} else {
		slog.Warn("R2 is not configured: image and release uploads are disabled")
	}
	projectSvc := services.NewProjectService(pool, cfg)
	if err := projectSvc.FailStaleEvents(ctx); err != nil {
		slog.Error("mark interrupted imports", "err", err)
	}
	projects := handlers.NewProjectHandler(projectSvc, store, cfg)
	account := handlers.NewAccountHandler(authSvc, projectSvc, store, cfg)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handlers.NewRouter(cfg, pool, authSvc, projects, account),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		slog.Info("dropzone server listening", "addr", srv.Addr, "env", cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("http server", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("shutdown", "err", err)
	}
}

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
