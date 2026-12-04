package config

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	AppEnv             string
	Port               string
	BaseURL            string
	WebhookBaseURL     string // public URL GitHub can reach; defaults to BaseURL
	FrontendURL        string
	CORSAllowedOrigins []string
	TrustProxyHeaders  bool
	LogLevel           string

	DatabaseURL   string
	RunMigrations bool

	Auth   AuthConfig
	GitHub GitHubConfig
	R2     R2Config
	Upload UploadConfig
}

type AuthConfig struct {
	JWTSecret          []byte
	JWTIssuer          string
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	BcryptCost         int
	CookieDomain       string
	CookieSecure       bool
	CookieSameSite     http.SameSite
	RateLimitPerMinute int
	// Per IP, for the public download endpoint
	DownloadRateLimitPerMinute int
}

type GitHubConfig struct {
	ClientID     string
	ClientSecret string
	CallbackURL  string
	// APIToken (GITHUB_TOKEN) authenticates release imports: 5,000 GitHub API
	// requests/hour instead of 60 per (often shared) outbound IP. Optional.
	APIToken string
}

func (g GitHubConfig) Enabled() bool { return g.ClientID != "" && g.ClientSecret != "" }

type R2Config struct {
	AccountID       string
	AccessKeyID     string
	SecretAccessKey string
	Bucket          string
	Endpoint        string
	PublicURL       string
	PresignTTL      time.Duration
}

func (r R2Config) Enabled() bool {
	return r.AccountID != "" && r.AccessKeyID != "" && r.SecretAccessKey != "" && r.Bucket != ""
}

type UploadConfig struct {
	MaxImageBytes       int64
	MaxReleaseFileBytes int64
	AllowedImageTypes   []string
	MaxProjectsPerUser  int
	MaxImagesPerProject int
}

func (c *Config) IsProduction() bool { return c.AppEnv == "production" }

// Load reads configuration from environment variables (populated from .env by main).
func Load() (*Config, error) {
	var errs []error
	p := &parser{errs: &errs}

	cfg := &Config{
		AppEnv:             p.str("APP_ENV", "development"),
		Port:               p.str("PORT", "8080"),
		BaseURL:            strings.TrimRight(p.str("BASE_URL", "http://localhost:8080"), "/"),
		FrontendURL:        strings.TrimRight(p.str("FRONTEND_URL", "http://localhost:3000"), "/"),
		WebhookBaseURL:     strings.TrimRight(p.str("WEBHOOK_BASE_URL", ""), "/"),
		CORSAllowedOrigins: p.list("CORS_ALLOWED_ORIGINS", "http://localhost:3000"),
		TrustProxyHeaders:  p.bool("TRUST_PROXY_HEADERS", false),
		LogLevel:           p.str("LOG_LEVEL", "info"),

		DatabaseURL:   p.required("DATABASE_URL"),
		RunMigrations: p.bool("RUN_MIGRATIONS", true),

		Auth: AuthConfig{
			JWTSecret:                  []byte(p.required("JWT_SECRET")),
			JWTIssuer:                  p.str("JWT_ISSUER", "dropzone"),
			AccessTokenTTL:             p.duration("ACCESS_TOKEN_TTL", 15*time.Minute),
			RefreshTokenTTL:            p.duration("REFRESH_TOKEN_TTL", 30*24*time.Hour),
			BcryptCost:                 p.int("BCRYPT_COST", 12),
			CookieDomain:               p.str("COOKIE_DOMAIN", ""),
			CookieSecure:               p.bool("COOKIE_SECURE", false),
			CookieSameSite:             p.sameSite("COOKIE_SAME_SITE", "lax"),
			RateLimitPerMinute:         p.int("AUTH_RATE_LIMIT_PER_MIN", 20),
			DownloadRateLimitPerMinute: p.int("DOWNLOAD_RATE_LIMIT_PER_MIN", 30),
		},

		GitHub: GitHubConfig{
			ClientID:     p.str("GITHUB_CLIENT_ID", ""),
			ClientSecret: p.str("GITHUB_CLIENT_SECRET", ""),
			CallbackURL:  p.str("GITHUB_CALLBACK_URL", ""),
			APIToken:     p.str("GITHUB_TOKEN", ""),
		},

		R2: R2Config{
			AccountID:       p.str("R2_ACCOUNT_ID", ""),
			AccessKeyID:     p.str("R2_ACCESS_KEY_ID", ""),
			SecretAccessKey: p.str("R2_SECRET_ACCESS_KEY", ""),
			Bucket:          p.str("R2_BUCKET_NAME", ""),
			Endpoint:        p.str("R2_ENDPOINT", ""),
			PublicURL:       strings.TrimRight(p.str("R2_PUBLIC_URL", ""), "/"),
			PresignTTL:      p.duration("R2_PRESIGN_TTL", 15*time.Minute),
		},

		Upload: UploadConfig{
			MaxImageBytes:       int64(p.int("MAX_IMAGE_SIZE_MB", 10)) << 20,
			MaxReleaseFileBytes: int64(p.int("MAX_RELEASE_FILE_SIZE_MB", 2048)) << 20,
			AllowedImageTypes:   p.list("ALLOWED_IMAGE_TYPES", "image/png,image/jpeg,image/webp,image/gif"),
			MaxProjectsPerUser:  p.int("MAX_PROJECTS_PER_USER", 100),
			MaxImagesPerProject: p.int("MAX_IMAGES_PER_PROJECT", 5),
		},
	}

	if cfg.R2.Endpoint == "" && cfg.R2.AccountID != "" {
		cfg.R2.Endpoint = fmt.Sprintf("https://%s.r2.cloudflarestorage.com", cfg.R2.AccountID)
	}

	if cfg.WebhookBaseURL == "" {
		cfg.WebhookBaseURL = cfg.BaseURL
	}
	if n := len(cfg.Auth.JWTSecret); n > 0 && n < 32 {
		errs = append(errs, errors.New("JWT_SECRET must be at least 32 characters"))
	}
	if cfg.Auth.BcryptCost < 10 || cfg.Auth.BcryptCost > 15 {
		errs = append(errs, errors.New("BCRYPT_COST must be between 10 and 15"))
	}
	if cfg.Auth.CookieSameSite == http.SameSiteNoneMode && !cfg.Auth.CookieSecure {
		errs = append(errs, errors.New("COOKIE_SAME_SITE=none requires COOKIE_SECURE=true"))
	}
	if cfg.IsProduction() && !cfg.Auth.CookieSecure {
		errs = append(errs, errors.New("COOKIE_SECURE must be true in production"))
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid config: %w", errors.Join(errs...))
	}
	return cfg, nil
}

type parser struct{ errs *[]error }

func (p parser) fail(key, msg string) { *p.errs = append(*p.errs, fmt.Errorf("%s: %s", key, msg)) }

func (p parser) str(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func (p parser) required(key string) string {
	v := p.str(key, "")
	if v == "" {
		p.fail(key, "is required")
	}
	return v
}

func (p parser) bool(key string, def bool) bool {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		p.fail(key, "must be true or false")
		return def
	}
	return b
}

func (p parser) int(key string, def int) int {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		p.fail(key, "must be an integer")
		return def
	}
	return n
}

func (p parser) duration(key string, def time.Duration) time.Duration {
	v := p.str(key, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		p.fail(key, "must be a positive duration like 15m or 720h")
		return def
	}
	return d
}

func (p parser) list(key, def string) []string {
	var out []string
	for _, s := range strings.Split(p.str(key, def), ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (p parser) sameSite(key, def string) http.SameSite {
	switch strings.ToLower(p.str(key, def)) {
	case "lax":
		return http.SameSiteLaxMode
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		p.fail(key, "must be lax, strict or none")
		return http.SameSiteLaxMode
	}
}
