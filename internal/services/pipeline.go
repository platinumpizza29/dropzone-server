package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"path"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/platinumpizza29/dropzone-server/internal/models"
)

// Pipeline event statuses.
const (
	EventRunning = "running"
	EventSuccess = "success"
	EventSkipped = "skipped"
	EventFailed  = "failed"
)

type PipelinePatch struct {
	Enabled            *bool
	TagPattern         *string
	IncludePrereleases *bool
}

func newWebhookSecret() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "whsec_" + hex.EncodeToString(b), nil
}

const pipelineCols = `project_id, enabled, tag_pattern, include_prereleases, webhook_secret, updated_at`

func scanPipeline(row pgx.Row) (*models.Pipeline, error) {
	var p models.Pipeline
	err := row.Scan(&p.ProjectID, &p.Enabled, &p.TagPattern, &p.IncludePrereleases, &p.WebhookSecret, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &p, err
}

// Pipeline returns the project's pipeline, creating it (disabled, with a
// fresh secret) the first time it is asked for.
func (s *ProjectService) Pipeline(ctx context.Context, projectID uuid.UUID) (*models.Pipeline, error) {
	secret, err := newWebhookSecret()
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(ctx,
		`INSERT INTO project_pipelines (project_id, webhook_secret) VALUES ($1, $2)
		 ON CONFLICT (project_id) DO NOTHING`, projectID, secret); err != nil {
		return nil, err
	}
	return s.findPipeline(ctx, projectID)
}

// findPipeline returns ErrNotFound when the project never set one up.
func (s *ProjectService) findPipeline(ctx context.Context, projectID uuid.UUID) (*models.Pipeline, error) {
	return scanPipeline(s.db.QueryRow(ctx,
		`SELECT `+pipelineCols+` FROM project_pipelines WHERE project_id = $1`, projectID))
}

// PipelineForWebhook loads the pipeline and its project for an incoming webhook.
func (s *ProjectService) PipelineForWebhook(ctx context.Context, projectID uuid.UUID) (*models.Pipeline, *models.Project, error) {
	pl, err := s.findPipeline(ctx, projectID)
	if err != nil {
		return nil, nil, err
	}
	p, err := scanProject(s.db.QueryRow(ctx, projectSelect+` WHERE p.id = $1`, projectID))
	return pl, p, err
}

func (s *ProjectService) UpdatePipeline(ctx context.Context, projectID uuid.UUID, in PipelinePatch) error {
	_, err := s.db.Exec(ctx,
		`UPDATE project_pipelines SET enabled = COALESCE($2, enabled), tag_pattern = COALESCE($3, tag_pattern),
		        include_prereleases = COALESCE($4, include_prereleases), updated_at = now()
		  WHERE project_id = $1`,
		projectID, in.Enabled, in.TagPattern, in.IncludePrereleases)
	return err
}

func (s *ProjectService) RotateWebhookSecret(ctx context.Context, projectID uuid.UUID) error {
	secret, err := newWebhookSecret()
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx,
		`UPDATE project_pipelines SET webhook_secret = $2, updated_at = now() WHERE project_id = $1`,
		projectID, secret)
	return err
}

// StartEvent writes an audit log entry; FinishEvent closes it.
func (s *ProjectService) StartEvent(ctx context.Context, projectID uuid.UUID, source, event, tag, status, message string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.db.QueryRow(ctx,
		`INSERT INTO pipeline_events (project_id, source, event, tag, status, message, finished_at)
		 VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $5 = 'running' THEN NULL ELSE now() END)
		 RETURNING id`,
		projectID, source, event, tag, status, message).Scan(&id)
	return id, err
}

func (s *ProjectService) FinishEvent(ctx context.Context, id uuid.UUID, status, message string) error {
	_, err := s.db.Exec(ctx,
		`UPDATE pipeline_events SET status = $2, message = $3, finished_at = now() WHERE id = $1`,
		id, status, message)
	return err
}

func (s *ProjectService) PipelineEvents(ctx context.Context, projectID uuid.UUID, limit int) ([]models.PipelineEvent, error) {
	rows, _ := s.db.Query(ctx,
		`SELECT id, source, event, tag, status, message, created_at, finished_at
		   FROM pipeline_events WHERE project_id = $1 ORDER BY created_at DESC LIMIT $2`, projectID, limit)
	events, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (models.PipelineEvent, error) {
		var e models.PipelineEvent
		return e, r.Scan(&e.ID, &e.Source, &e.Event, &e.Tag, &e.Status, &e.Message, &e.CreatedAt, &e.FinishedAt)
	})
	if events == nil {
		events = []models.PipelineEvent{}
	}
	return events, err
}

// FailStaleEvents marks imports that were running when the server stopped.
// shortcut: imports run in-process; a crash mid-import leaves a partial release
// that the next sync completes. Move to a job queue if imports get heavy.
func (s *ProjectService) FailStaleEvents(ctx context.Context) error {
	_, err := s.db.Exec(ctx,
		`UPDATE pipeline_events SET status = 'failed', message = 'Server restarted during import; run the sync again',
		        finished_at = now()
		  WHERE status = 'running'`)
	return err
}

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested)
// ---------------------------------------------------------------------------

// GitHubRepo returns "owner/repo" for a github.com URL, or "" if it is not one.
func GitHubRepo(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Hostname(), "github.com") {
		return ""
	}
	parts := strings.Split(strings.Trim(strings.TrimSuffix(u.Path, ".git"), "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[0] + "/" + parts[1]
}

// ValidTagPattern reports whether a glob like "v*" is usable.
func ValidTagPattern(p string) bool {
	if p == "" || len(p) > 100 {
		return false
	}
	_, err := path.Match(p, "")
	return err == nil
}

// TagSkipReason explains why a release should not be imported, or "" to import it.
func TagSkipReason(pl *models.Pipeline, tag string, prerelease bool) string {
	if ok, _ := path.Match(pl.TagPattern, tag); !ok {
		return "Tag " + tag + " does not match the pattern " + pl.TagPattern
	}
	if prerelease && !pl.IncludePrereleases {
		return "Pre-releases are not imported (turn on “Include pre-releases” to change this)"
	}
	return ""
}
