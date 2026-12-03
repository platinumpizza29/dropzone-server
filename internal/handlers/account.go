package handlers

import (
	"errors"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/middleware"
	"github.com/platinumpizza29/dropzone-server/internal/services"
	"github.com/platinumpizza29/dropzone-server/internal/storage"
	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

type AccountHandler struct {
	auth     *services.AuthService
	projects *services.ProjectService
	uploads
}

func NewAccountHandler(auth *services.AuthService, projects *services.ProjectService, store *storage.R2, cfg *config.Config) *AccountHandler {
	return &AccountHandler{auth: auth, projects: projects, uploads: uploads{store: store, cfg: cfg}}
}

// GET /api/v1/users/{username}
func (h *AccountHandler) Profile(w http.ResponseWriter, r *http.Request) {
	p, err := h.auth.PublicProfile(r.Context(), chi.URLParam(r, "username"))
	if errors.Is(err, services.ErrUserNotFound) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "User not found")
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"user": p})
}

type updateProfileRequest struct {
	Username    *string `json:"username"`
	DisplayName *string `json:"display_name"`
	Bio         *string `json:"bio"`
}

// PATCH /api/v1/account — any subset of username, display_name, bio.
// Changing username changes the user's profile URL.
func (h *AccountHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	var req updateProfileRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	fields := map[string]string{}
	if req.Username != nil {
		*req.Username = strings.TrimSpace(*req.Username)
		addField(fields, "username", utils.ValidateUsername(*req.Username))
	}
	if req.DisplayName != nil {
		*req.DisplayName = strings.TrimSpace(*req.DisplayName)
		addField(fields, "display_name", utils.ValidateDisplayName(*req.DisplayName))
	}
	if req.Bio != nil {
		*req.Bio = strings.TrimSpace(*req.Bio)
		addField(fields, "bio", utils.ValidateMaxLen(*req.Bio, 1000))
	}
	if len(fields) > 0 {
		utils.WriteValidationError(w, fields)
		return
	}

	info, _ := middleware.Auth(r.Context())
	user, err := h.auth.UpdateProfile(r.Context(), info.UserID, services.ProfilePatch(req))
	if errors.Is(err, services.ErrUsernameTaken) {
		utils.WriteJSON(w, http.StatusConflict, utils.ErrorBody{Error: utils.ErrorDetail{
			Code: "username_taken", Message: err.Error(), Fields: map[string]string{"username": "is already taken"}}})
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"user": user})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// POST /api/v1/account/password — also logs out all other sessions.
func (h *AccountHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if msg := utils.ValidatePassword(req.NewPassword); msg != "" {
		utils.WriteValidationError(w, map[string]string{"new_password": msg})
		return
	}
	info, _ := middleware.Auth(r.Context())
	err := h.auth.ChangePassword(r.Context(), info.UserID, info.SessionID, req.CurrentPassword, req.NewPassword)
	if writePasswordError(w, err, "current_password") {
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type changeEmailRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// POST /api/v1/account/email — the new email is unverified until verification exists.
func (h *AccountHandler) ChangeEmail(w http.ResponseWriter, r *http.Request) {
	var req changeEmailRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Email = utils.NormalizeEmail(req.Email)
	if msg := utils.ValidateEmail(req.Email); msg != "" {
		utils.WriteValidationError(w, map[string]string{"email": msg})
		return
	}
	info, _ := middleware.Auth(r.Context())
	user, err := h.auth.ChangeEmail(r.Context(), info.UserID, req.Email, req.Password)
	if writePasswordError(w, err, "password") {
		return
	}
	if errors.Is(err, services.ErrEmailTaken) {
		utils.WriteJSON(w, http.StatusConflict, utils.ErrorBody{Error: utils.ErrorDetail{
			Code: "email_taken", Message: err.Error(), Fields: map[string]string{"email": "is already registered"}}})
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"user": user})
}

// POST /api/v1/account/avatar/upload-url — same flow as project images.
func (h *AccountHandler) AvatarUploadURL(w http.ResponseWriter, r *http.Request) {
	if !h.requireStorage(w) {
		return
	}
	var req uploadURLRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	fields := map[string]string{}
	if !slices.Contains(h.cfg.Upload.AllowedImageTypes, req.ContentType) {
		fields["content_type"] = "must be one of " + strings.Join(h.cfg.Upload.AllowedImageTypes, ", ")
	}
	addField(fields, "size_bytes", validateSize(req.SizeBytes, h.cfg.Upload.MaxImageBytes))
	if len(fields) > 0 {
		utils.WriteValidationError(w, fields)
		return
	}
	info, _ := middleware.Auth(r.Context())
	ext := strings.ToLower(path.Ext(utils.SanitizeFilename(req.Filename)))
	h.writeUploadURL(w, r, avatarPrefix(info.UserID)+uuid.NewString()+ext, req.ContentType, req.SizeBytes)
}

// POST /api/v1/account/avatar  {key} — call after the PUT to R2 succeeded.
func (h *AccountHandler) SetAvatar(w http.ResponseWriter, r *http.Request) {
	if !h.requireStorage(w) {
		return
	}
	var req confirmUploadRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	info, _ := middleware.Auth(r.Context())
	rest, found := strings.CutPrefix(req.Key, avatarPrefix(info.UserID))
	if !found || rest == "" || strings.Contains(rest, "/") {
		utils.WriteValidationError(w, map[string]string{"key": "is not an avatar upload key for this account"})
		return
	}
	if _, _, ok := h.verifyUpload(w, r, req.Key, h.cfg.Upload.MaxImageBytes, h.cfg.Upload.AllowedImageTypes); !ok {
		return
	}
	url := h.projects.ObjectURL(req.Key)
	old, err := h.auth.SetAvatar(r.Context(), info.UserID, &url)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	if key := h.avatarKey(info.UserID, old); key != "" && key != req.Key {
		h.deleteObjects(r, key)
	}
	h.writeMe(w, r, info.UserID)
}

// DELETE /api/v1/account/avatar
func (h *AccountHandler) DeleteAvatar(w http.ResponseWriter, r *http.Request) {
	info, _ := middleware.Auth(r.Context())
	old, err := h.auth.SetAvatar(r.Context(), info.UserID, nil)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.deleteObjects(r, h.avatarKey(info.UserID, old))
	h.writeMe(w, r, info.UserID)
}

type deleteAccountRequest struct {
	Password string `json:"password"`
}

// DELETE /api/v1/account  {password} — deletes the user, all their projects and files.
func (h *AccountHandler) DeleteAccount(w http.ResponseWriter, r *http.Request) {
	var req deleteAccountRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	info, _ := middleware.Auth(r.Context())
	user, err := h.auth.GetUser(r.Context(), info.UserID)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	// GitHub-only accounts get ErrNoPassword here; they set a password first via /account/password.
	err = h.auth.VerifyPassword(r.Context(), info.UserID, req.Password)
	if writePasswordError(w, err, "password") {
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}

	keys, err := h.projects.DeleteUser(r.Context(), info.UserID)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	if key := h.avatarKey(info.UserID, user.AvatarURL); key != "" {
		keys = append(keys, key)
	}
	h.deleteObjects(r, keys...)
	clearRefreshCookie(w, h.cfg)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------

func (h *AccountHandler) writeMe(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	user, err := h.auth.GetUser(r.Context(), userID)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"user": user})
}

// avatarKey returns the R2 key behind an avatar URL we stored, or "" for
// external avatars (e.g. GitHub) and empty values.
func (h *AccountHandler) avatarKey(userID uuid.UUID, url *string) string {
	if url == nil {
		return ""
	}
	prefix := h.projects.ObjectURL(avatarPrefix(userID))
	if prefix == "" || !strings.HasPrefix(*url, prefix) {
		return ""
	}
	return avatarPrefix(userID) + strings.TrimPrefix(*url, prefix)
}

func avatarPrefix(userID uuid.UUID) string {
	return "users/" + userID.String() + "/avatar/"
}

// writePasswordError handles wrong/missing password errors; returns true if it wrote a response.
func writePasswordError(w http.ResponseWriter, err error, field string) bool {
	switch {
	case errors.Is(err, services.ErrWrongPassword):
		utils.WriteJSON(w, http.StatusForbidden, utils.ErrorBody{Error: utils.ErrorDetail{
			Code: "wrong_password", Message: err.Error(), Fields: map[string]string{field: "is incorrect"}}})
	case errors.Is(err, services.ErrNoPassword):
		utils.WriteError(w, http.StatusForbidden, "no_password", err.Error())
	default:
		return false
	}
	return true
}
