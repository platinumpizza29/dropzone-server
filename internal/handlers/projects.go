package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/middleware"
	"github.com/platinumpizza29/dropzone-server/internal/models"
	"github.com/platinumpizza29/dropzone-server/internal/services"
	"github.com/platinumpizza29/dropzone-server/internal/storage"
	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

// Release files are always served as downloads, never rendered by the browser.
const releaseFileContentType = "application/octet-stream"

// uploads holds the R2 helpers shared by the project and account handlers.
type uploads struct {
	store *storage.R2 // nil when R2 is not configured
	cfg   *config.Config
}

type ProjectHandler struct {
	svc *services.ProjectService
	uploads
}

func NewProjectHandler(svc *services.ProjectService, store *storage.R2, cfg *config.Config) *ProjectHandler {
	return &ProjectHandler{svc: svc, uploads: uploads{store: store, cfg: cfg}}
}

// ---------------------------------------------------------------------------
// Projects
// ---------------------------------------------------------------------------

type createProjectRequest struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	RepoURL     string `json:"repo_url"`
	License     string `json:"license"`
	Category    string `json:"category"`
}

// POST /api/v1/projects
func (h *ProjectHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req createProjectRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	in := services.ProjectInput{
		Slug:        strings.ToLower(strings.TrimSpace(req.Slug)),
		Name:        strings.TrimSpace(req.Name),
		Summary:     strings.TrimSpace(req.Summary),
		Description: req.Description,
		RepoURL:     strings.TrimSpace(req.RepoURL),
		License:     strings.TrimSpace(req.License),
		Category:    strings.TrimSpace(req.Category),
	}
	fields := map[string]string{}
	addField(fields, "slug", utils.ValidateSlug(in.Slug))
	addField(fields, "name", validateName(in.Name))
	addField(fields, "summary", utils.ValidateMaxLen(in.Summary, 280))
	addField(fields, "description", utils.ValidateMaxLen(in.Description, 50_000))
	addField(fields, "repo_url", validateRepoURL(in.RepoURL))
	addField(fields, "license", validateLicense(in.License))
	addField(fields, "category", validateCategory(in.Category))
	if len(fields) > 0 {
		utils.WriteValidationError(w, fields)
		return
	}

	info, _ := middleware.Auth(r.Context())
	p, err := h.svc.Create(r.Context(), info.UserID, in)
	switch {
	case errors.Is(err, services.ErrSlugTaken):
		utils.WriteJSON(w, http.StatusConflict, utils.ErrorBody{Error: utils.ErrorDetail{
			Code: "slug_taken", Message: err.Error(), Fields: map[string]string{"slug": "is already taken"}}})
	case errors.Is(err, services.ErrProjectLimit):
		utils.WriteError(w, http.StatusForbidden, "project_limit", fmt.Sprintf("You can have at most %d projects", h.cfg.Upload.MaxProjectsPerUser))
	case err != nil:
		utils.WriteInternalError(w, r, err)
	default:
		utils.WriteJSON(w, http.StatusCreated, map[string]any{"project": p})
	}
}

// GET /api/v1/projects?q=&limit=&offset=
func (h *ProjectHandler) List(w http.ResponseWriter, r *http.Request) {
	h.list(w, r, "")
}

// GET /api/v1/users/{username}/projects
func (h *ProjectHandler) ListByUser(w http.ResponseWriter, r *http.Request) {
	h.list(w, r, chi.URLParam(r, "username"))
}

func (h *ProjectHandler) list(w http.ResponseWriter, r *http.Request, owner string) {
	q := r.URL.Query()
	limit := clampInt(q.Get("limit"), 20, 1, 100)
	offset := clampInt(q.Get("offset"), 0, 0, 1_000_000)
	projects, err := h.svc.List(r.Context(), services.ListProjectsInput{
		Query: strings.TrimSpace(q.Get("q")), OwnerUsername: owner, Limit: limit, Offset: offset,
	})
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"projects": projects, "limit": limit, "offset": offset})
}

// GET /api/v1/projects/{slug}
func (h *ProjectHandler) Get(w http.ResponseWriter, r *http.Request) {
	p, ok := h.loadProject(w, r)
	if ok {
		utils.WriteJSON(w, http.StatusOK, map[string]any{"project": p})
	}
}

// Field order must match services.ProjectPatch: Update converts between them.
type updateProjectRequest struct {
	Name        *string `json:"name"`
	Summary     *string `json:"summary"`
	Description *string `json:"description"`
	RepoURL     *string `json:"repo_url"`
	License     *string `json:"license"`
	Category    *string `json:"category"`
}

// PATCH /api/v1/projects/{slug}
func (h *ProjectHandler) Update(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	var req updateProjectRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	fields := map[string]string{}
	if req.Name != nil {
		*req.Name = strings.TrimSpace(*req.Name)
		addField(fields, "name", validateName(*req.Name))
	}
	if req.Summary != nil {
		*req.Summary = strings.TrimSpace(*req.Summary)
		addField(fields, "summary", utils.ValidateMaxLen(*req.Summary, 280))
	}
	if req.Description != nil {
		addField(fields, "description", utils.ValidateMaxLen(*req.Description, 50_000))
	}
	if req.RepoURL != nil {
		*req.RepoURL = strings.TrimSpace(*req.RepoURL)
		addField(fields, "repo_url", validateRepoURL(*req.RepoURL))
	}
	if req.License != nil {
		*req.License = strings.TrimSpace(*req.License)
		addField(fields, "license", validateLicense(*req.License))
	}
	if req.Category != nil {
		*req.Category = strings.TrimSpace(*req.Category)
		addField(fields, "category", validateCategory(*req.Category))
	}
	if len(fields) > 0 {
		utils.WriteValidationError(w, fields)
		return
	}

	if err := h.svc.Update(r.Context(), p.ID, services.ProjectPatch(req)); err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.Get(w, r)
}

// DELETE /api/v1/projects/{slug}
func (h *ProjectHandler) Delete(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	keys, err := h.svc.Delete(r.Context(), p.ID)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.deleteObjects(r, keys...)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------------

type uploadURLRequest struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	SizeBytes   int64  `json:"size_bytes"`
}

// POST /api/v1/projects/{slug}/images/upload-url
func (h *ProjectHandler) ImageUploadURL(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok || !h.requireStorage(w) {
		return
	}
	if len(p.Images) >= h.cfg.Upload.MaxImagesPerProject {
		h.writeImageLimit(w)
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

	ext := strings.ToLower(path.Ext(utils.SanitizeFilename(req.Filename)))
	key := imagePrefix(p.ID) + uuid.NewString() + ext
	h.writeUploadURL(w, r, key, req.ContentType, req.SizeBytes)
}

type confirmUploadRequest struct {
	Key string `json:"key"`
}

// POST /api/v1/projects/{slug}/images  — call after the PUT to R2 succeeded.
func (h *ProjectHandler) AddImage(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok || !h.requireStorage(w) {
		return
	}
	var req confirmUploadRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rest, found := strings.CutPrefix(req.Key, imagePrefix(p.ID))
	if !found || rest == "" || strings.Contains(rest, "/") {
		utils.WriteValidationError(w, map[string]string{"key": "is not an upload key for this project"})
		return
	}
	size, contentType, ok := h.verifyUpload(w, r, req.Key, h.cfg.Upload.MaxImageBytes, h.cfg.Upload.AllowedImageTypes)
	if !ok {
		return
	}

	img, err := h.svc.AddImage(r.Context(), p.ID, req.Key, contentType, size)
	if errors.Is(err, services.ErrFileExists) {
		utils.WriteError(w, http.StatusConflict, "already_added", "This image was already added")
		return
	}
	if errors.Is(err, services.ErrImageLimit) {
		h.deleteObjects(r, req.Key)
		h.writeImageLimit(w)
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusCreated, map[string]any{"image": img})
}

// DELETE /api/v1/projects/{slug}/images/{imageID}
func (h *ProjectHandler) DeleteImage(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	imageID, err := uuid.Parse(chi.URLParam(r, "imageID"))
	if err != nil {
		utils.WriteError(w, http.StatusNotFound, "not_found", "Image not found")
		return
	}
	key, err := h.svc.DeleteImage(r.Context(), p.ID, imageID)
	if errors.Is(err, services.ErrNotFound) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "Image not found")
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.deleteObjects(r, key)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------------------
// Releases
// ---------------------------------------------------------------------------

// GET /api/v1/projects/{slug}/releases
func (h *ProjectHandler) ListReleases(w http.ResponseWriter, r *http.Request) {
	p, ok := h.loadProject(w, r)
	if !ok {
		return
	}
	rels, err := h.svc.ListReleases(r.Context(), p.ID)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"releases": rels})
}

// GET /api/v1/projects/{slug}/releases/{version}
func (h *ProjectHandler) GetRelease(w http.ResponseWriter, r *http.Request) {
	p, ok := h.loadProject(w, r)
	if !ok {
		return
	}
	if rel, ok := h.loadRelease(w, r, p); ok {
		utils.WriteJSON(w, http.StatusOK, map[string]any{"release": rel})
	}
}

type createReleaseRequest struct {
	Version string `json:"version"`
	Title   string `json:"title"`
	Notes   string `json:"notes"`
}

// POST /api/v1/projects/{slug}/releases
func (h *ProjectHandler) CreateRelease(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	var req createReleaseRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.Version = strings.TrimSpace(req.Version)
	req.Title = strings.TrimSpace(req.Title)
	fields := map[string]string{}
	addField(fields, "version", utils.ValidateVersion(req.Version))
	addField(fields, "title", utils.ValidateMaxLen(req.Title, 200))
	addField(fields, "notes", utils.ValidateMaxLen(req.Notes, 50_000))
	if len(fields) > 0 {
		utils.WriteValidationError(w, fields)
		return
	}

	rel, err := h.svc.CreateRelease(r.Context(), p.ID, req.Version, req.Title, req.Notes)
	if errors.Is(err, services.ErrVersionTaken) {
		utils.WriteJSON(w, http.StatusConflict, utils.ErrorBody{Error: utils.ErrorDetail{
			Code: "version_taken", Message: err.Error(), Fields: map[string]string{"version": "already exists"}}})
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusCreated, map[string]any{"release": rel})
}

// DELETE /api/v1/projects/{slug}/releases/{version}
func (h *ProjectHandler) DeleteRelease(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	rel, ok := h.loadRelease(w, r, p)
	if !ok {
		return
	}
	keys, err := h.svc.DeleteRelease(r.Context(), rel.ID)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.deleteObjects(r, keys...)
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/v1/projects/{slug}/releases/{version}/files/upload-url
func (h *ProjectHandler) FileUploadURL(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok || !h.requireStorage(w) {
		return
	}
	rel, ok := h.loadRelease(w, r, p)
	if !ok {
		return
	}
	var req uploadURLRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	filename := utils.SanitizeFilename(req.Filename)
	fields := map[string]string{}
	if filename == "" {
		fields["filename"] = "is required"
	}
	addField(fields, "size_bytes", validateSize(req.SizeBytes, h.cfg.Upload.MaxReleaseFileBytes))
	if len(fields) > 0 {
		utils.WriteValidationError(w, fields)
		return
	}
	for _, f := range rel.Files {
		if f.Filename == filename {
			utils.WriteError(w, http.StatusConflict, "file_exists", services.ErrFileExists.Error())
			return
		}
	}

	key := releasePrefix(p.ID, rel.ID) + uuid.NewString() + "/" + filename
	h.writeUploadURL(w, r, key, releaseFileContentType, req.SizeBytes)
}

// POST /api/v1/projects/{slug}/releases/{version}/files  — call after the PUT to R2 succeeded.
func (h *ProjectHandler) AddReleaseFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok || !h.requireStorage(w) {
		return
	}
	rel, ok := h.loadRelease(w, r, p)
	if !ok {
		return
	}
	var req confirmUploadRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	// Expected shape: <release prefix>/<uuid>/<sanitized filename>
	rest, found := strings.CutPrefix(req.Key, releasePrefix(p.ID, rel.ID))
	id, filename, _ := strings.Cut(rest, "/")
	if _, err := uuid.Parse(id); !found || err != nil || filename == "" || utils.SanitizeFilename(filename) != filename {
		utils.WriteValidationError(w, map[string]string{"key": "is not an upload key for this release"})
		return
	}
	size, _, ok := h.verifyUpload(w, r, req.Key, h.cfg.Upload.MaxReleaseFileBytes, nil)
	if !ok {
		return
	}

	f, err := h.svc.AddReleaseFile(r.Context(), rel.ID, filename, req.Key, releaseFileContentType, size)
	if errors.Is(err, services.ErrFileExists) {
		utils.WriteError(w, http.StatusConflict, "file_exists", err.Error())
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusCreated, map[string]any{"file": f})
}

// DELETE /api/v1/projects/{slug}/releases/{version}/files/{fileID}
func (h *ProjectHandler) DeleteReleaseFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	rel, ok := h.loadRelease(w, r, p)
	if !ok {
		return
	}
	fileID, err := uuid.Parse(chi.URLParam(r, "fileID"))
	if err != nil {
		utils.WriteError(w, http.StatusNotFound, "not_found", "File not found")
		return
	}
	key, err := h.svc.DeleteReleaseFile(r.Context(), rel.ID, fileID)
	if errors.Is(err, services.ErrNotFound) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "File not found")
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.deleteObjects(r, key)
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/v1/files/{fileID}/download — counts the download, then redirects to R2.
func (h *ProjectHandler) Download(w http.ResponseWriter, r *http.Request) {
	fileID, err := uuid.Parse(chi.URLParam(r, "fileID"))
	if err != nil {
		utils.WriteError(w, http.StatusNotFound, "not_found", "File not found")
		return
	}
	url, err := h.svc.RecordDownload(r.Context(), fileID, h.downloadMeta(r))
	if errors.Is(err, services.ErrNotFound) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "File not found")
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	if url == "" {
		utils.WriteError(w, http.StatusServiceUnavailable, "storage_unavailable", "R2_PUBLIC_URL is not configured")
		return
	}
	http.Redirect(w, r, url, http.StatusFound)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func (h *ProjectHandler) loadProject(w http.ResponseWriter, r *http.Request) (*models.Project, bool) {
	p, err := h.svc.Get(r.Context(), chi.URLParam(r, "slug"))
	if errors.Is(err, services.ErrNotFound) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "Project not found")
		return nil, false
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return nil, false
	}
	return p, true
}

// ownedProject loads the project and checks the logged-in user owns it.
func (h *ProjectHandler) ownedProject(w http.ResponseWriter, r *http.Request) (*models.Project, bool) {
	p, ok := h.loadProject(w, r)
	if !ok {
		return nil, false
	}
	if info, _ := middleware.Auth(r.Context()); info.UserID != p.OwnerID {
		utils.WriteError(w, http.StatusForbidden, "forbidden", "You do not own this project")
		return nil, false
	}
	return p, true
}

func (h *ProjectHandler) loadRelease(w http.ResponseWriter, r *http.Request, p *models.Project) (*models.Release, bool) {
	rel, err := h.svc.GetRelease(r.Context(), p.ID, chi.URLParam(r, "version"))
	if errors.Is(err, services.ErrNotFound) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "Release not found")
		return nil, false
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return nil, false
	}
	return rel, true
}

func (h *uploads) requireStorage(w http.ResponseWriter) bool {
	if h.store == nil {
		utils.WriteError(w, http.StatusServiceUnavailable, "storage_unavailable", "File storage (R2) is not configured")
		return false
	}
	return true
}

// shortcut: uploads that are never confirmed stay in R2 as orphans; add an R2
// lifecycle rule or a cleanup job once storage cost matters.
func (h *uploads) writeUploadURL(w http.ResponseWriter, r *http.Request, key, contentType string, size int64) {
	url, expires, err := h.store.PresignPut(r.Context(), key, contentType, size)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{
		"key":        key,
		"upload_url": url,
		"method":     http.MethodPut,
		"headers":    map[string]string{"Content-Type": contentType},
		"expires_at": expires,
	})
}

// verifyUpload checks the object really exists in R2 with an allowed size and
// type. Bad uploads are deleted. allowedTypes nil means any type.
func (h *uploads) verifyUpload(w http.ResponseWriter, r *http.Request, key string, maxBytes int64, allowedTypes []string) (int64, string, bool) {
	size, contentType, err := h.store.Head(r.Context(), key)
	if errors.Is(err, storage.ErrNotFound) {
		utils.WriteValidationError(w, map[string]string{"key": "no uploaded file found; PUT the file to upload_url first"})
		return 0, "", false
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return 0, "", false
	}
	if msg := validateSize(size, maxBytes); msg != "" || (allowedTypes != nil && !slices.Contains(allowedTypes, contentType)) {
		h.deleteObjects(r, key)
		utils.WriteValidationError(w, map[string]string{"key": "uploaded file has a disallowed size or type"})
		return 0, "", false
	}
	return size, contentType, true
}

// deleteObjects removes files from R2. Failures are logged, not returned: the
// database rows are already gone, so the worst case is an orphaned object.
func (h *uploads) deleteObjects(r *http.Request, keys ...string) {
	if h.store == nil || len(keys) == 0 {
		return
	}
	if err := h.store.Delete(r.Context(), keys...); err != nil {
		slog.Error("delete R2 objects", "keys", keys, "err", err)
	}
}

func (h *ProjectHandler) writeImageLimit(w http.ResponseWriter) {
	utils.WriteError(w, http.StatusConflict, "image_limit",
		fmt.Sprintf("A project can have at most %d images; delete one first", h.cfg.Upload.MaxImagesPerProject))
}

func imagePrefix(projectID uuid.UUID) string {
	return "projects/" + projectID.String() + "/images/"
}

func releasePrefix(projectID, releaseID uuid.UUID) string {
	return "projects/" + projectID.String() + "/releases/" + releaseID.String() + "/"
}

func validateName(name string) string {
	if name == "" {
		return "is required"
	}
	return utils.ValidateMaxLen(name, 100)
}

// Categories match the landing page's "Explore by Category" list.
var categories = []string{"developer-tools", "ai-ml", "security", "business", "data-infra", "productivity", "media", "system"}

func validateCategory(c string) string {
	if c == "" || slices.Contains(categories, c) {
		return ""
	}
	return "must be one of " + strings.Join(categories, ", ")
}

func validateLicense(l string) string {
	if len(l) > 64 || strings.ContainsAny(l, "\n\r<>") {
		return "must be a short license id like MIT or Apache-2.0"
	}
	return ""
}

// validateRepoURL allows "" or an https URL; the pipeline additionally needs github.com.
func validateRepoURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(raw) > 300 {
		return "must be an https URL like https://github.com/owner/repo"
	}
	return ""
}

func validateSize(size, max int64) string {
	if size <= 0 {
		return "must be greater than 0"
	}
	if size > max {
		return fmt.Sprintf("must be at most %d MB", max>>20)
	}
	return ""
}

// downloadMeta collects what analytics keeps about a download. The IP is
// stored only as a keyed hash, so unique visitors can be counted but not identified.
func (h *ProjectHandler) downloadMeta(r *http.Request) services.DownloadMeta {
	mac := hmac.New(sha256.New, h.cfg.Auth.JWTSecret)
	mac.Write([]byte(sessionMeta(r).IP))
	meta := services.DownloadMeta{
		UserAgent: r.UserAgent(),
		Referer:   r.Referer(),
		IPHash:    hex.EncodeToString(mac.Sum(nil))[:32],
	}
	// CF-IPCountry is only trustworthy when we sit behind Cloudflare.
	if c := r.Header.Get("CF-IPCountry"); h.cfg.TrustProxyHeaders && len(c) == 2 && c != "XX" {
		meta.Country = strings.ToUpper(c)
	}
	return meta
}

func clampInt(s string, def, lo, hi int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return max(lo, min(n, hi))
}
