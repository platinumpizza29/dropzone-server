package handlers

import (
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/middleware"
	"github.com/platinumpizza29/dropzone-server/internal/services"
	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

const refreshCookieName = "dz_refresh"
const refreshCookiePath = "/api/v1/auth"

type AuthHandler struct {
	auth *services.AuthService
	cfg  *config.Config
}

func NewAuthHandler(auth *services.AuthService, cfg *config.Config) *AuthHandler {
	return &AuthHandler{auth: auth, cfg: cfg}
}

type registerRequest struct {
	Email       string `json:"email"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
}

// POST /api/v1/auth/register
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Email = utils.NormalizeEmail(req.Email)
	req.Username = strings.TrimSpace(req.Username)
	req.DisplayName = strings.TrimSpace(req.DisplayName)

	fields := map[string]string{}
	addField(fields, "email", utils.ValidateEmail(req.Email))
	addField(fields, "username", utils.ValidateUsername(req.Username))
	addField(fields, "password", utils.ValidatePassword(req.Password))
	addField(fields, "display_name", utils.ValidateDisplayName(req.DisplayName))
	if len(fields) > 0 {
		utils.WriteValidationError(w, fields)
		return
	}

	res, err := h.auth.Register(r.Context(), services.RegisterInput{
		Email: req.Email, Username: req.Username, Password: req.Password, DisplayName: req.DisplayName,
	}, sessionMeta(r))
	switch {
	case errors.Is(err, services.ErrEmailTaken):
		utils.WriteJSON(w, http.StatusConflict, utils.ErrorBody{Error: utils.ErrorDetail{
			Code: "email_taken", Message: err.Error(), Fields: map[string]string{"email": "is already registered"}}})
		return
	case errors.Is(err, services.ErrUsernameTaken):
		utils.WriteJSON(w, http.StatusConflict, utils.ErrorBody{Error: utils.ErrorDetail{
			Code: "username_taken", Message: err.Error(), Fields: map[string]string{"username": "is already taken"}}})
		return
	case err != nil:
		utils.WriteInternalError(w, r, err)
		return
	}

	h.setRefreshCookie(w, res.Tokens.RefreshToken, res.Tokens.RefreshTokenExpiresAt)
	utils.WriteJSON(w, http.StatusCreated, res)
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// POST /api/v1/auth/login
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Email = utils.NormalizeEmail(req.Email)
	if req.Email == "" || req.Password == "" {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", "email and password are required")
		return
	}

	res, err := h.auth.Login(r.Context(), req.Email, req.Password, sessionMeta(r))
	if errors.Is(err, services.ErrInvalidCredentials) {
		utils.WriteError(w, http.StatusUnauthorized, "invalid_credentials", err.Error())
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}

	h.setRefreshCookie(w, res.Tokens.RefreshToken, res.Tokens.RefreshTokenExpiresAt)
	utils.WriteJSON(w, http.StatusOK, res)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

// POST /api/v1/auth/refresh
// Accepts the refresh token from the dz_refresh cookie (browsers) or the JSON body (CLI/mobile).
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	token := h.refreshTokenFrom(w, r)
	res, err := h.auth.Refresh(r.Context(), token, sessionMeta(r))
	if errors.Is(err, services.ErrInvalidRefreshToken) || errors.Is(err, services.ErrUserNotFound) {
		h.clearRefreshCookie(w)
		utils.WriteError(w, http.StatusUnauthorized, "invalid_refresh_token", services.ErrInvalidRefreshToken.Error())
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}

	h.setRefreshCookie(w, res.Tokens.RefreshToken, res.Tokens.RefreshTokenExpiresAt)
	utils.WriteJSON(w, http.StatusOK, res)
}

// POST /api/v1/auth/logout
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if err := h.auth.Logout(r.Context(), h.refreshTokenFrom(w, r)); err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.clearRefreshCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/v1/auth/logout-all  (requires auth)
func (h *AuthHandler) LogoutAll(w http.ResponseWriter, r *http.Request) {
	info, _ := middleware.Auth(r.Context())
	if err := h.auth.LogoutAll(r.Context(), info.UserID); err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.clearRefreshCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/v1/auth/me  (requires auth)
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	info, _ := middleware.Auth(r.Context())
	user, err := h.auth.GetUser(r.Context(), info.UserID)
	if errors.Is(err, services.ErrUserNotFound) {
		utils.WriteError(w, http.StatusUnauthorized, "unauthorized", "User no longer exists")
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"user": user})
}

// ---------------------------------------------------------------------------

func (h *AuthHandler) refreshTokenFrom(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(refreshCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	if r.ContentLength != 0 {
		var req refreshRequest
		if err := utils.DecodeJSON(w, r, &req); err == nil {
			return req.RefreshToken
		}
	}
	return ""
}

func (h *AuthHandler) setRefreshCookie(w http.ResponseWriter, token string, expires time.Time) {
	setRefreshCookie(w, h.cfg, token, expires)
}

func setRefreshCookie(w http.ResponseWriter, cfg *config.Config, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    token,
		Path:     refreshCookiePath,
		Domain:   cfg.Auth.CookieDomain,
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		HttpOnly: true,
		Secure:   cfg.Auth.CookieSecure,
		SameSite: cfg.Auth.CookieSameSite,
	})
}

func (h *AuthHandler) clearRefreshCookie(w http.ResponseWriter) { clearRefreshCookie(w, h.cfg) }

func clearRefreshCookie(w http.ResponseWriter, cfg *config.Config) {
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    "",
		Path:     refreshCookiePath,
		Domain:   cfg.Auth.CookieDomain,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   cfg.Auth.CookieSecure,
		SameSite: cfg.Auth.CookieSameSite,
	})
}

func sessionMeta(r *http.Request) services.SessionMeta {
	ua := r.UserAgent()
	if len(ua) > 512 {
		ua = ua[:512]
	}
	// RemoteAddr is "host:port" normally, or a bare IP after chi's RealIP middleware.
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	return services.SessionMeta{UserAgent: ua, IP: ip}
}

func addField(fields map[string]string, name, msg string) {
	if msg != "" {
		fields[name] = msg
	}
}
