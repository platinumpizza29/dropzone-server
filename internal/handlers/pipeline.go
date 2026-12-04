package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/platinumpizza29/dropzone-server/internal/middleware"
	"github.com/platinumpizza29/dropzone-server/internal/models"
	"github.com/platinumpizza29/dropzone-server/internal/services"
	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

// githubAPIBase is overridden in tests.
var githubAPIBase = "https://api.github.com"

// No overall timeout: release assets can be large. Each import has its own deadline.
var githubClient = &http.Client{}

type ghAsset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	URL  string `json:"browser_download_url"`
}

type ghRelease struct {
	TagName    string    `json:"tag_name"`
	Name       string    `json:"name"`
	Body       string    `json:"body"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Assets     []ghAsset `json:"assets"`
}

// ---------------------------------------------------------------------------
// Settings (owner only)
// ---------------------------------------------------------------------------

// GET /api/v1/projects/{slug}/pipeline
func (h *ProjectHandler) GetPipeline(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	h.writePipeline(w, r, p)
}

type updatePipelineRequest struct {
	Enabled            *bool   `json:"enabled"`
	TagPattern         *string `json:"tag_pattern"`
	IncludePrereleases *bool   `json:"include_prereleases"`
}

// PATCH /api/v1/projects/{slug}/pipeline
func (h *ProjectHandler) UpdatePipeline(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	var req updatePipelineRequest
	if err := utils.DecodeJSON(w, r, &req); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.TagPattern != nil {
		*req.TagPattern = strings.TrimSpace(*req.TagPattern)
		if !services.ValidTagPattern(*req.TagPattern) {
			utils.WriteValidationError(w, map[string]string{"tag_pattern": "must be a glob like v* or v*.*.*"})
			return
		}
	}
	if _, err := h.svc.Pipeline(r.Context(), p.ID); err != nil { // make sure the row exists
		utils.WriteInternalError(w, r, err)
		return
	}
	if err := h.svc.UpdatePipeline(r.Context(), p.ID, services.PipelinePatch(req)); err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.writePipeline(w, r, p)
}

// POST /api/v1/projects/{slug}/pipeline/rotate-secret
func (h *ProjectHandler) RotatePipelineSecret(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok {
		return
	}
	if _, err := h.svc.Pipeline(r.Context(), p.ID); err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	if err := h.svc.RotateWebhookSecret(r.Context(), p.ID); err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	h.writePipeline(w, r, p)
}

func (h *ProjectHandler) writePipeline(w http.ResponseWriter, r *http.Request, p *models.Project) {
	pl, err := h.svc.Pipeline(r.Context(), p.ID)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	pl.WebhookURL = h.cfg.WebhookBaseURL + "/api/v1/hooks/github/" + p.ID.String()
	events, err := h.svc.PipelineEvents(r.Context(), p.ID, 25)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{
		"pipeline":       pl,
		"github_repo":    services.GitHubRepo(p.RepoURL),
		"storage_ready":  h.store != nil,
		"events":         events,
		"max_file_bytes": h.cfg.Upload.MaxReleaseFileBytes,
	})
}

type syncRequest struct {
	Tag string `json:"tag"` // "" = latest release
}

// POST /api/v1/projects/{slug}/pipeline/sync — import a GitHub release now.
// Ignores the on/off switch and tag pattern: the owner asked for this tag.
func (h *ProjectHandler) SyncPipeline(w http.ResponseWriter, r *http.Request) {
	p, ok := h.ownedProject(w, r)
	if !ok || !h.requireStorage(w) {
		return
	}
	var req syncRequest
	if r.ContentLength != 0 {
		if err := utils.DecodeJSON(w, r, &req); err != nil {
			utils.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	repo := services.GitHubRepo(p.RepoURL)
	if repo == "" {
		utils.WriteValidationError(w, map[string]string{"repo_url": "must be set to a github.com repository first"})
		return
	}
	req.Tag = strings.TrimSpace(req.Tag)
	endpoint := "/repos/" + repo + "/releases/latest"
	if req.Tag != "" {
		endpoint = "/repos/" + repo + "/releases/tags/" + url.PathEscape(req.Tag)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	rel, status, err := fetchGitHubRelease(ctx, endpoint, h.cfg.GitHub.APIToken)
	switch {
	case status == http.StatusNotFound:
		msg := "No published release found on GitHub for " + repo
		if req.Tag != "" {
			msg = "No published release with tag " + req.Tag + " on " + repo
		}
		utils.WriteError(w, http.StatusNotFound, "release_not_found", msg+" (private repositories are not supported yet)")
		return
	case status == http.StatusForbidden || status == http.StatusTooManyRequests:
		utils.WriteError(w, http.StatusTooManyRequests, "github_rate_limited", "GitHub rate limit reached; try again in a few minutes")
		return
	case err != nil:
		slog.Error("fetch github release", "repo", repo, "err", err)
		utils.WriteError(w, http.StatusBadGateway, "github_unavailable", "Could not reach GitHub")
		return
	}

	eventID, err := h.startImport(p, "manual", "import", rel)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusAccepted, map[string]any{"event_id": eventID, "tag": rel.TagName})
}

func fetchGitHubRelease(ctx context.Context, endpoint, token string) (ghRelease, int, error) {
	var rel ghRelease
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, githubAPIBase+endpoint, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := githubClient.Do(req)
	if err != nil {
		return rel, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return rel, resp.StatusCode, fmt.Errorf("github status %d", resp.StatusCode)
	}
	return rel, resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, 5<<20)).Decode(&rel)
}

// ---------------------------------------------------------------------------
// Webhook (public, authenticated by HMAC signature)
// ---------------------------------------------------------------------------

type releaseWebhook struct {
	Action     string    `json:"action"`
	Release    ghRelease `json:"release"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

// POST /api/v1/hooks/github/{projectID}
func (h *ProjectHandler) GitHubWebhook(w http.ResponseWriter, r *http.Request) {
	projectID, err := uuid.Parse(chi.URLParam(r, "projectID"))
	if err != nil {
		utils.WriteError(w, http.StatusNotFound, "not_found", "Unknown webhook")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 5<<20))
	if err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", "Could not read body")
		return
	}
	pl, p, err := h.svc.PipelineForWebhook(r.Context(), projectID)
	if errors.Is(err, services.ErrNotFound) {
		utils.WriteError(w, http.StatusNotFound, "not_found", "Unknown webhook")
		return
	}
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	// Unsigned or wrongly signed requests are rejected before anything is logged.
	if !validSignature(pl.WebhookSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		utils.WriteError(w, http.StatusUnauthorized, "bad_signature", "Signature does not match the webhook secret")
		return
	}

	log := func(status, tag, msg string) {
		if _, err := h.svc.StartEvent(r.Context(), p.ID, "webhook", "release.published", tag, status, msg); err != nil {
			slog.Error("log pipeline event", "err", err)
		}
	}

	switch r.Header.Get("X-GitHub-Event") {
	case "ping":
		if _, err := h.svc.StartEvent(r.Context(), p.ID, "webhook", "ping", "", services.EventSuccess,
			"GitHub connected: webhook signature verified"); err != nil {
			slog.Error("log pipeline event", "err", err)
		}
		utils.WriteJSON(w, http.StatusOK, map[string]string{"status": "pong"})
		return
	case "release":
	default:
		utils.WriteJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}

	var hook releaseWebhook
	if err := json.Unmarshal(body, &hook); err != nil {
		utils.WriteError(w, http.StatusBadRequest, "bad_request", "Invalid release payload")
		return
	}
	// "published" fires once per release, after its files are attached when
	// created from a draft or the GitHub UI. Other actions are ignored.
	if hook.Action != "published" {
		utils.WriteJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}
	tag := hook.Release.TagName
	repo := services.GitHubRepo(p.RepoURL)
	switch {
	case !pl.Enabled:
		log(services.EventSkipped, tag, "Automatic release import is turned off")
	case repo == "":
		log(services.EventSkipped, tag, "Set the project's GitHub repository URL to accept releases")
	case !strings.EqualFold(hook.Repository.FullName, repo):
		log(services.EventSkipped, tag, "Release came from "+hook.Repository.FullName+", but this project is linked to "+repo)
	default:
		if reason := services.TagSkipReason(pl, tag, hook.Release.Prerelease); reason != "" {
			log(services.EventSkipped, tag, reason)
			break
		}
		if h.store == nil {
			log(services.EventFailed, tag, "File storage (R2) is not configured on the server")
			break
		}
		if _, err := h.startImport(p, "webhook", "release.published", hook.Release); err != nil {
			utils.WriteInternalError(w, r, err)
			return
		}
	}
	utils.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func validSignature(secret string, body []byte, header string) bool {
	sig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// ---------------------------------------------------------------------------
// Import: GitHub release -> Dropzone release + files in R2
// ---------------------------------------------------------------------------

// startImport logs a running event and imports in the background, because
// GitHub gives up on a webhook after 10 seconds.
func (h *ProjectHandler) startImport(p *models.Project, source, event string, rel ghRelease) (uuid.UUID, error) {
	if msg := utils.ValidateVersion(rel.TagName); msg != "" {
		_, err := h.svc.StartEvent(context.Background(), p.ID, source, event, rel.TagName, services.EventFailed,
			"Tag can't be used as a version: it "+msg)
		return uuid.Nil, err
	}
	id, err := h.svc.StartEvent(context.Background(), p.ID, source, event, rel.TagName, services.EventRunning,
		fmt.Sprintf("Importing %d file(s) from GitHub", len(rel.Assets)))
	if err != nil {
		return uuid.Nil, err
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		status, msg := h.importRelease(ctx, p, rel)
		if err := h.svc.FinishEvent(context.Background(), id, status, msg); err != nil {
			slog.Error("finish pipeline event", "id", id, "err", err)
		}
	}()
	return id, nil
}

func (h *ProjectHandler) importRelease(ctx context.Context, p *models.Project, gh ghRelease) (status, message string) {
	title := gh.Name
	if len(title) > 200 {
		title = title[:200]
	}
	notes := gh.Body
	if len(notes) > 50_000 {
		notes = notes[:50_000]
	}

	rel, err := h.svc.GetRelease(ctx, p.ID, gh.TagName)
	if errors.Is(err, services.ErrNotFound) {
		rel, err = h.svc.CreateRelease(ctx, p.ID, gh.TagName, title, notes)
		if errors.Is(err, services.ErrVersionTaken) { // a concurrent import won the race
			rel, err = h.svc.GetRelease(ctx, p.ID, gh.TagName)
		}
	}
	if err != nil {
		slog.Error("import: release", "project", p.Slug, "tag", gh.TagName, "err", err)
		return services.EventFailed, "Could not create the release"
	}

	have := map[string]bool{}
	for _, f := range rel.Files {
		have[f.Filename] = true
	}
	var imported, skipped int
	var failures []string
	for _, a := range gh.Assets {
		name := utils.SanitizeFilename(a.Name)
		switch {
		case name == "":
			failures = append(failures, a.Name+": invalid file name")
		case have[name]:
			skipped++
		case a.Size <= 0 || a.Size > h.cfg.Upload.MaxReleaseFileBytes:
			failures = append(failures, fmt.Sprintf("%s: size must be 1 byte to %d MB", name, h.cfg.Upload.MaxReleaseFileBytes>>20))
		default:
			if err := h.importAsset(ctx, p, rel, name, a); err != nil {
				slog.Error("import: asset", "project", p.Slug, "file", name, "err", err)
				failures = append(failures, name+": "+err.Error())
				continue
			}
			have[name] = true
			imported++
		}
	}

	msg := fmt.Sprintf("Imported %d file(s) into %s", imported, rel.Version)
	if skipped > 0 {
		msg += fmt.Sprintf(", %d already present", skipped)
	}
	if len(gh.Assets) == 0 {
		msg = "Created " + rel.Version + " (the GitHub release has no attached files)"
	}
	if len(failures) > 0 {
		return services.EventFailed, msg + ". Failed: " + strings.Join(failures, "; ")
	}
	return services.EventSuccess, msg
}

// importAsset streams one file from GitHub straight into R2 via a presigned PUT,
// so large files never sit in memory or on disk.
func (h *ProjectHandler) importAsset(ctx context.Context, p *models.Project, rel *models.Release, name string, a ghAsset) error {
	key := releasePrefix(p.ID, rel.ID) + uuid.NewString() + "/" + name
	putURL, _, err := h.store.PresignPut(ctx, key, releaseFileContentType, a.Size)
	if err != nil {
		return errors.New("could not prepare storage upload")
	}

	get, _ := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	src, err := githubClient.Do(get)
	if err != nil {
		return errors.New("download from GitHub failed")
	}
	defer src.Body.Close()
	if src.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned %d for the file (private repositories are not supported yet)", src.StatusCode)
	}

	put, _ := http.NewRequestWithContext(ctx, http.MethodPut, putURL, src.Body)
	put.ContentLength = a.Size
	put.Header.Set("Content-Type", releaseFileContentType)
	res, err := http.DefaultClient.Do(put)
	if err != nil {
		return errors.New("upload to storage failed")
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		return fmt.Errorf("storage rejected the upload (%d)", res.StatusCode)
	}

	size, _, err := h.store.Head(ctx, key)
	if err != nil || size != a.Size {
		h.deleteKeys(ctx, key)
		return errors.New("uploaded file did not match GitHub's size")
	}
	if _, err := h.svc.AddReleaseFile(ctx, rel.ID, name, key, releaseFileContentType, size); err != nil {
		h.deleteKeys(ctx, key)
		if errors.Is(err, services.ErrFileExists) {
			return errors.New("already added by another import")
		}
		return errors.New("could not save the file record")
	}
	return nil
}

func (h *ProjectHandler) deleteKeys(ctx context.Context, keys ...string) {
	if err := h.store.Delete(ctx, keys...); err != nil {
		slog.Error("delete R2 objects", "keys", keys, "err", err)
	}
}

// ---------------------------------------------------------------------------
// Analytics (owner only)
// ---------------------------------------------------------------------------

// GET /api/v1/account/analytics?days=30&project=slug
func (h *ProjectHandler) Analytics(w http.ResponseWriter, r *http.Request) {
	info, _ := middleware.Auth(r.Context())
	days := clampInt(r.URL.Query().Get("days"), 30, 1, 365)
	var projectID *uuid.UUID
	if slug := r.URL.Query().Get("project"); slug != "" {
		p, err := h.svc.Get(r.Context(), slug)
		if errors.Is(err, services.ErrNotFound) || (err == nil && p.OwnerID != info.UserID) {
			utils.WriteError(w, http.StatusNotFound, "not_found", "Project not found")
			return
		}
		if err != nil {
			utils.WriteInternalError(w, r, err)
			return
		}
		projectID = &p.ID
	}
	a, err := h.svc.Analytics(r.Context(), info.UserID, projectID, days)
	if err != nil {
		utils.WriteInternalError(w, r, err)
		return
	}
	utils.WriteJSON(w, http.StatusOK, map[string]any{"analytics": a})
}
