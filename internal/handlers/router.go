package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/go-chi/httprate"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/middleware"
	"github.com/platinumpizza29/dropzone-server/internal/services"
	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

func NewRouter(cfg *config.Config, pool *pgxpool.Pool, authSvc *services.AuthService, projects *ProjectHandler, account *AccountHandler) http.Handler {
	r := chi.NewRouter()

	r.Use(chimw.RequestID)
	if cfg.TrustProxyHeaders {
		r.Use(chimw.RealIP)
	}
	r.Use(chimw.Logger)
	r.Use(chimw.Recoverer)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   cfg.CORSAllowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			utils.WriteError(w, http.StatusServiceUnavailable, "db_unavailable", "Database unreachable")
			return
		}
		utils.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	auth := NewAuthHandler(authSvc, cfg)
	requireAuth := middleware.RequireAuth(authSvc)

	r.Route("/api/v1", func(r chi.Router) {
		r.Route("/auth", func(r chi.Router) {
			r.Group(func(r chi.Router) {
				r.Use(rateLimit(cfg.Auth.RateLimitPerMinute))
				r.Post("/register", auth.Register)
				r.Post("/login", auth.Login)
				r.Post("/refresh", auth.Refresh)
			})
			r.Post("/logout", auth.Logout)

			r.Group(func(r chi.Router) {
				r.Use(requireAuth)
				r.Get("/me", auth.Me)
				r.Post("/logout-all", auth.LogoutAll)
			})

			github := NewGitHubHandler(authSvc, cfg)
			r.With(rateLimit(cfg.Auth.RateLimitPerMinute)).Get("/github", github.Start)
			r.With(rateLimit(cfg.Auth.RateLimitPerMinute)).Get("/github/callback", github.Callback)
		})

		// Public
		r.Get("/projects", projects.List)
		r.Get("/users/{username}", account.Profile)
		r.Get("/users/{username}/projects", projects.ListByUser)
		r.Get("/projects/{slug}", projects.Get)
		r.Get("/projects/{slug}/releases", projects.ListReleases)
		r.Get("/projects/{slug}/releases/{version}", projects.GetRelease)
		r.With(rateLimit(cfg.Auth.DownloadRateLimitPerMinute)).Get("/files/{fileID}/download", projects.Download)

		// GitHub webhooks: public, but every request must carry a valid HMAC signature.
		r.With(rateLimit(120)).Post("/hooks/github/{projectID}", projects.GitHubWebhook)

		// Owner only
		r.Group(func(r chi.Router) {
			r.Use(requireAuth)
			r.Post("/projects", projects.Create)
			r.Patch("/projects/{slug}", projects.Update)
			r.Delete("/projects/{slug}", projects.Delete)

			r.Post("/projects/{slug}/images/upload-url", projects.ImageUploadURL)
			r.Post("/projects/{slug}/images", projects.AddImage)
			r.Delete("/projects/{slug}/images/{imageID}", projects.DeleteImage)

			r.Post("/projects/{slug}/releases", projects.CreateRelease)
			r.Delete("/projects/{slug}/releases/{version}", projects.DeleteRelease)
			r.Post("/projects/{slug}/releases/{version}/files/upload-url", projects.FileUploadURL)
			r.Post("/projects/{slug}/releases/{version}/files", projects.AddReleaseFile)
			r.Delete("/projects/{slug}/releases/{version}/files/{fileID}", projects.DeleteReleaseFile)

			r.Get("/projects/{slug}/pipeline", projects.GetPipeline)
			r.Patch("/projects/{slug}/pipeline", projects.UpdatePipeline)
			r.Post("/projects/{slug}/pipeline/rotate-secret", projects.RotatePipelineSecret)
			r.With(rateLimit(cfg.Auth.RateLimitPerMinute)).Post("/projects/{slug}/pipeline/sync", projects.SyncPipeline)
			r.Get("/account/analytics", projects.Analytics)

			r.Patch("/account", account.UpdateProfile)
			r.Post("/account/avatar/upload-url", account.AvatarUploadURL)
			r.Post("/account/avatar", account.SetAvatar)
			r.Delete("/account/avatar", account.DeleteAvatar)
			// These check the password, so they share the login rate limit.
			r.Group(func(r chi.Router) {
				r.Use(rateLimit(cfg.Auth.RateLimitPerMinute))
				r.Post("/account/password", account.ChangePassword)
				r.Post("/account/email", account.ChangeEmail)
				r.Delete("/account", account.DeleteAccount)
			})
		})
	})

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "Route not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		utils.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
	})

	return r
}

// rateLimit allows perMinute requests per client IP and answers with a JSON 429.
func rateLimit(perMinute int) func(http.Handler) http.Handler {
	return httprate.Limit(perMinute, time.Minute,
		httprate.WithKeyFuncs(httprate.KeyByIP),
		httprate.WithLimitHandler(func(w http.ResponseWriter, r *http.Request) {
			utils.WriteError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests, try again in a minute")
		}))
}
