package handlers

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/models"
	"github.com/platinumpizza29/dropzone-server/internal/services"
	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

const (
	oauthStateCookie = "dz_oauth_state"
	githubCookiePath = "/api/v1/auth/github"
)

// GitHubHandler implements "Sign in with GitHub" (OAuth web flow).
//
//  1. Frontend links to GET /api/v1/auth/github?redirect=/some/page
//  2. GitHub sends the user back to /api/v1/auth/github/callback
//  3. We set the refresh-token cookie and redirect to FRONTEND_URL + redirect.
//     The frontend then calls POST /api/v1/auth/refresh to get an access token.
//     On failure we redirect to FRONTEND_URL/login?error=<code>.
type GitHubHandler struct {
	auth   *services.AuthService
	cfg    *config.Config
	client *http.Client

	// GitHub endpoints; overridden in tests.
	authorizeURL string
	tokenURL     string
	apiURL       string
}

func NewGitHubHandler(auth *services.AuthService, cfg *config.Config) *GitHubHandler {
	return &GitHubHandler{
		auth:         auth,
		cfg:          cfg,
		client:       &http.Client{Timeout: 10 * time.Second},
		authorizeURL: "https://github.com/login/oauth/authorize",
		tokenURL:     "https://github.com/login/oauth/access_token",
		apiURL:       "https://api.github.com",
	}
}

// GET /api/v1/auth/github?redirect=/path
func (h *GitHubHandler) Start(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.GitHub.Enabled() {
		utils.WriteError(w, http.StatusNotImplemented, "github_disabled", "GitHub login is not configured")
		return
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	state := base64.RawURLEncoding.EncodeToString(b)
	redirect := safeRedirect(r.URL.Query().Get("redirect"))

	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookie,
		Value:    state + "." + base64.RawURLEncoding.EncodeToString([]byte(redirect)),
		Path:     githubCookiePath,
		MaxAge:   600,
		HttpOnly: true,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteLaxMode, // must survive the top-level redirect back from github.com
	})
	q := url.Values{
		"client_id":    {h.cfg.GitHub.ClientID},
		"redirect_uri": {h.cfg.GitHub.CallbackURL},
		"scope":        {"read:user user:email"},
		"state":        {state},
	}
	http.Redirect(w, r, h.authorizeURL+"?"+q.Encode(), http.StatusFound)
}

// GET /api/v1/auth/github/callback?code=...&state=...
func (h *GitHubHandler) Callback(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.GitHub.Enabled() {
		utils.WriteError(w, http.StatusNotImplemented, "github_disabled", "GitHub login is not configured")
		return
	}
	state, redirect := h.readStateCookie(r)
	http.SetCookie(w, &http.Cookie{Name: oauthStateCookie, Path: githubCookiePath, MaxAge: -1,
		HttpOnly: true, Secure: h.cfg.Auth.CookieSecure, SameSite: http.SameSiteLaxMode})

	q := r.URL.Query()
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 {
		h.fail(w, r, "invalid_state", nil)
		return
	}
	if q.Get("error") != "" { // user pressed "Cancel" on GitHub
		h.fail(w, r, "github_denied", nil)
		return
	}

	identity, err := h.fetchIdentity(r.Context(), q.Get("code"))
	if err != nil {
		h.fail(w, r, "github_failed", err)
		return
	}
	res, err := h.auth.LoginWithOAuth(r.Context(), *identity, sessionMeta(r))
	if errors.Is(err, services.ErrOAuthNoVerifiedEmail) {
		h.fail(w, r, "github_no_verified_email", nil)
		return
	}
	if err != nil {
		h.fail(w, r, "github_failed", err)
		return
	}

	setRefreshCookie(w, h.cfg, res.Tokens.RefreshToken, res.Tokens.RefreshTokenExpiresAt)
	http.Redirect(w, r, h.cfg.FrontendURL+redirect, http.StatusFound)
}

func (h *GitHubHandler) fail(w http.ResponseWriter, r *http.Request, code string, err error) {
	if err != nil {
		slog.Error("github login", "code", code, "err", err)
	}
	http.Redirect(w, r, h.cfg.FrontendURL+"/login?error="+code, http.StatusFound)
}

func (h *GitHubHandler) readStateCookie(r *http.Request) (state, redirect string) {
	c, err := r.Cookie(oauthStateCookie)
	if err != nil {
		return "", ""
	}
	state, enc, _ := strings.Cut(c.Value, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(enc)
	return state, safeRedirect(string(raw))
}

// fetchIdentity exchanges the OAuth code and reads the user's profile and verified email.
func (h *GitHubHandler) fetchIdentity(ctx context.Context, code string) (*models.OAuthIdentity, error) {
	if code == "" {
		return nil, errors.New("missing code")
	}
	form := url.Values{
		"client_id":     {h.cfg.GitHub.ClientID},
		"client_secret": {h.cfg.GitHub.ClientSecret},
		"code":          {code},
		"redirect_uri":  {h.cfg.GitHub.CallbackURL},
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h.tokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := h.doJSON(req, &tok); err != nil {
		return nil, fmt.Errorf("exchange code: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, fmt.Errorf("exchange code: %s %s", tok.Error, tok.ErrorDesc)
	}

	var user struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := h.githubGet(ctx, tok.AccessToken, "/user", &user); err != nil {
		return nil, err
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := h.githubGet(ctx, tok.AccessToken, "/user/emails", &emails); err != nil {
		return nil, err
	}

	id := &models.OAuthIdentity{
		Provider:         models.OAuthProviderGitHub,
		ProviderUserID:   strconv.FormatInt(user.ID, 10),
		ProviderUsername: user.Login,
		DisplayName:      user.Name,
		AvatarURL:        user.AvatarURL,
	}
	// Prefer the primary email if verified, else any verified one.
	for _, e := range emails {
		if e.Verified && (e.Primary || id.Email == "") {
			id.Email, id.EmailVerified = utils.NormalizeEmail(e.Email), true
		}
	}
	return id, nil
}

func (h *GitHubHandler) githubGet(ctx context.Context, token, path string, dst any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, h.apiURL+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if err := h.doJSON(req, dst); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return nil
}

func (h *GitHubHandler) doJSON(req *http.Request, dst any) error {
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, 1<<20)
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(body, 300))
		return fmt.Errorf("status %d: %s", resp.StatusCode, msg)
	}
	return json.NewDecoder(body).Decode(dst)
}

// safeRedirect only allows same-site paths like "/dashboard", never "//evil.com".
func safeRedirect(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, `/\`) || len(p) > 512 {
		return "/"
	}
	return p
}
