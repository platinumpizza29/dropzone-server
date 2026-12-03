package services

import (
	"context"
	"errors"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/models"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrSlugTaken    = errors.New("project slug is already taken")
	ErrProjectLimit = errors.New("project limit reached")
	ErrVersionTaken = errors.New("a release with this version already exists")
	ErrFileExists   = errors.New("a file with this name already exists in the release")
	ErrImageLimit   = errors.New("image limit reached")
)

type ProjectService struct {
	db         *pgxpool.Pool
	publicURL  string
	baseURL    string
	maxPerUser int
	maxImages  int
}

func NewProjectService(db *pgxpool.Pool, cfg *config.Config) *ProjectService {
	return &ProjectService{db: db, publicURL: cfg.R2.PublicURL, baseURL: cfg.BaseURL, maxPerUser: cfg.Upload.MaxProjectsPerUser, maxImages: cfg.Upload.MaxImagesPerProject}
}

type ProjectInput struct {
	Slug        string
	Name        string
	Summary     string
	Description string
	RepoURL     string
	License     string
	Category    string
}

type ProjectPatch struct {
	Name        *string
	Summary     *string
	Description *string
	RepoURL     *string
	License     *string
	Category    *string
}

type ListProjectsInput struct {
	Query         string
	OwnerUsername string
	Limit         int
	Offset        int
}

const projectSelect = `SELECT p.id, p.owner_id, u.username, p.slug, p.name, p.summary, p.description,
		p.repo_url, p.license, p.category, p.created_at, p.updated_at
	FROM projects p JOIN users u ON u.id = p.owner_id`

func scanProject(row pgx.Row) (*models.Project, error) {
	var p models.Project
	err := row.Scan(&p.ID, &p.OwnerID, &p.OwnerUsername, &p.Slug, &p.Name, &p.Summary, &p.Description,
		&p.RepoURL, &p.License, &p.Category, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &p, err
}

// ---------------------------------------------------------------------------
// Projects
// ---------------------------------------------------------------------------

func (s *ProjectService) Create(ctx context.Context, ownerID uuid.UUID, in ProjectInput) (*models.Project, error) {
	// The WHERE clause enforces the per-user limit in the same statement.
	tag, err := s.db.Exec(ctx,
		`INSERT INTO projects (owner_id, slug, name, summary, description, repo_url, license, category)
		 SELECT $1, $2, $3, $4, $5, $7, $8, $9
		 WHERE (SELECT count(*) FROM projects WHERE owner_id = $1) < $6`,
		ownerID, in.Slug, in.Name, in.Summary, in.Description, s.maxPerUser, in.RepoURL, in.License, in.Category)
	if isUniqueViolation(err, "projects_slug_key") {
		return nil, ErrSlugTaken
	}
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrProjectLimit
	}
	return s.Get(ctx, in.Slug)
}

// Get returns a project with its images.
func (s *ProjectService) Get(ctx context.Context, slug string) (*models.Project, error) {
	p, err := scanProject(s.db.QueryRow(ctx, projectSelect+` WHERE p.slug = lower($1)`, slug))
	if err != nil {
		return nil, err
	}
	rows, _ := s.db.Query(ctx,
		`SELECT id, object_key, content_type, size_bytes, created_at
		   FROM project_images WHERE project_id = $1 ORDER BY created_at`, p.ID)
	p.Images, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (models.ProjectImage, error) {
		var img models.ProjectImage
		err := row.Scan(&img.ID, &img.Key, &img.ContentType, &img.SizeBytes, &img.CreatedAt)
		img.URL = s.ObjectURL(img.Key)
		return img, err
	})
	return p, err
}

func (s *ProjectService) List(ctx context.Context, in ListProjectsInput) ([]models.Project, error) {
	rows, _ := s.db.Query(ctx, projectSelect+`
		WHERE ($1 = '' OR p.name ILIKE '%' || $1 || '%' OR p.summary ILIKE '%' || $1 || '%' OR p.slug ILIKE '%' || $1 || '%')
		  AND ($2 = '' OR lower(u.username) = lower($2))
		ORDER BY p.updated_at DESC
		LIMIT $3 OFFSET $4`,
		in.Query, in.OwnerUsername, in.Limit, in.Offset)
	projects, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (models.Project, error) {
		p, err := scanProject(row)
		if err != nil {
			return models.Project{}, err
		}
		return *p, nil
	})
	if projects == nil {
		projects = []models.Project{}
	}
	return projects, err
}

func (s *ProjectService) Update(ctx context.Context, id uuid.UUID, in ProjectPatch) error {
	_, err := s.db.Exec(ctx,
		`UPDATE projects SET name = COALESCE($2, name), summary = COALESCE($3, summary),
		        description = COALESCE($4, description), repo_url = COALESCE($5, repo_url),
		        license = COALESCE($6, license), category = COALESCE($7, category), updated_at = now()
		  WHERE id = $1`,
		id, in.Name, in.Summary, in.Description, in.RepoURL, in.License, in.Category)
	return err
}

// Delete removes the project and returns the storage keys of all its files,
// which the caller must delete from R2.
func (s *ProjectService) Delete(ctx context.Context, id uuid.UUID) ([]string, error) {
	return s.deleteReturningKeys(ctx,
		`SELECT object_key FROM project_images WHERE project_id = $1
		 UNION ALL
		 SELECT f.object_key FROM release_files f JOIN releases r ON r.id = f.release_id WHERE r.project_id = $1`,
		`DELETE FROM projects WHERE id = $1`, id)
}

// DeleteUser deletes the account with all its projects and returns the storage
// keys of their files, which the caller must delete from R2.
func (s *ProjectService) DeleteUser(ctx context.Context, userID uuid.UUID) ([]string, error) {
	return s.deleteReturningKeys(ctx,
		`SELECT i.object_key FROM project_images i JOIN projects p ON p.id = i.project_id WHERE p.owner_id = $1
		 UNION ALL
		 SELECT f.object_key FROM release_files f
		   JOIN releases r ON r.id = f.release_id JOIN projects p ON p.id = r.project_id WHERE p.owner_id = $1`,
		`DELETE FROM users WHERE id = $1`, userID)
}

// ---------------------------------------------------------------------------
// Images
// ---------------------------------------------------------------------------

func (s *ProjectService) AddImage(ctx context.Context, projectID uuid.UUID, key, contentType string, size int64) (*models.ProjectImage, error) {
	img := models.ProjectImage{Key: key, URL: s.ObjectURL(key), ContentType: contentType, SizeBytes: size}
	err := s.db.QueryRow(ctx,
		`INSERT INTO project_images (project_id, object_key, content_type, size_bytes)
		 SELECT $1, $2, $3, $4
		 WHERE (SELECT count(*) FROM project_images WHERE project_id = $1) < $5
		 RETURNING id, created_at`,
		projectID, key, contentType, size, s.maxImages).Scan(&img.ID, &img.CreatedAt)
	if isUniqueViolation(err, "project_images_object_key_key") {
		return nil, ErrFileExists
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrImageLimit
	}
	return &img, err
}

// DeleteImage returns the deleted image's storage key.
func (s *ProjectService) DeleteImage(ctx context.Context, projectID, imageID uuid.UUID) (string, error) {
	var key string
	err := s.db.QueryRow(ctx,
		`DELETE FROM project_images WHERE id = $1 AND project_id = $2 RETURNING object_key`,
		imageID, projectID).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return key, err
}

// ---------------------------------------------------------------------------
// Releases
// ---------------------------------------------------------------------------

func (s *ProjectService) CreateRelease(ctx context.Context, projectID uuid.UUID, version, title, notes string) (*models.Release, error) {
	rel := models.Release{Version: version, Title: title, Notes: notes, Files: []models.ReleaseFile{}}
	err := s.db.QueryRow(ctx,
		`WITH r AS (
		   INSERT INTO releases (project_id, version, title, notes) VALUES ($1, $2, $3, $4)
		   RETURNING id, created_at
		 ), touch AS (
		   UPDATE projects SET updated_at = now() WHERE id = $1
		 )
		 SELECT id, created_at FROM r`,
		projectID, version, title, notes).Scan(&rel.ID, &rel.CreatedAt)
	if isUniqueViolation(err, "releases_project_version_key") {
		return nil, ErrVersionTaken
	}
	return &rel, err
}

// ListReleases returns releases newest first, each with its files.
func (s *ProjectService) ListReleases(ctx context.Context, projectID uuid.UUID) ([]models.Release, error) {
	return s.queryReleases(ctx, `WHERE project_id = $1`, projectID)
}

func (s *ProjectService) GetRelease(ctx context.Context, projectID uuid.UUID, version string) (*models.Release, error) {
	rels, err := s.queryReleases(ctx, `WHERE project_id = $1 AND version = $2`, projectID, version)
	if err != nil {
		return nil, err
	}
	if len(rels) == 0 {
		return nil, ErrNotFound
	}
	return &rels[0], nil
}

func (s *ProjectService) DeleteRelease(ctx context.Context, releaseID uuid.UUID) ([]string, error) {
	return s.deleteReturningKeys(ctx,
		`SELECT object_key FROM release_files WHERE release_id = $1`,
		`DELETE FROM releases WHERE id = $1`, releaseID)
}

func (s *ProjectService) AddReleaseFile(ctx context.Context, releaseID uuid.UUID, filename, key, contentType string, size int64) (*models.ReleaseFile, error) {
	f := models.ReleaseFile{ReleaseID: releaseID, Filename: filename, Key: key, ContentType: contentType, SizeBytes: size}
	err := s.db.QueryRow(ctx,
		`INSERT INTO release_files (release_id, filename, object_key, content_type, size_bytes)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
		releaseID, filename, key, contentType, size).Scan(&f.ID, &f.CreatedAt)
	if isUniqueViolation(err, "release_files_release_filename_key") || isUniqueViolation(err, "release_files_object_key_key") {
		return nil, ErrFileExists
	}
	f.DownloadURL = s.downloadURL(f.ID)
	return &f, err
}

func (s *ProjectService) DeleteReleaseFile(ctx context.Context, releaseID, fileID uuid.UUID) (string, error) {
	var key string
	err := s.db.QueryRow(ctx,
		`DELETE FROM release_files WHERE id = $1 AND release_id = $2 RETURNING object_key`,
		fileID, releaseID).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return key, err
}

// RecordDownload bumps the download counter, logs an analytics event and
// returns the file's public URL.
// shortcut: every request counts (no per-IP dedupe), add dedupe if counts get gamed.
func (s *ProjectService) RecordDownload(ctx context.Context, fileID uuid.UUID, meta DownloadMeta) (string, error) {
	var key, filename string
	var size int64
	var projectID uuid.UUID
	err := s.db.QueryRow(ctx,
		`UPDATE release_files f SET download_count = download_count + 1
		   FROM releases r WHERE f.id = $1 AND r.id = f.release_id
		 RETURNING f.object_key, f.filename, f.size_bytes, r.project_id`,
		fileID).Scan(&key, &filename, &size, &projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	// Analytics must never block a download, so a failed insert is only logged.
	if _, err := s.db.Exec(ctx,
		`INSERT INTO download_events (file_id, project_id, bytes, platform, client, country, referrer, ip_hash)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		fileID, projectID, size, PlatformOf(filename), ClientOf(meta.UserAgent),
		meta.Country, ReferrerHost(meta.Referer), meta.IPHash); err != nil {
		slog.Error("record download event", "file", fileID, "err", err)
	}
	return s.ObjectURL(key), nil
}

// ObjectURL is the public URL of a stored object ("" if R2_PUBLIC_URL is unset).
// shortcut: all files are public via R2_PUBLIC_URL; private projects would need presigned GETs.
func (s *ProjectService) ObjectURL(key string) string {
	if s.publicURL == "" {
		return ""
	}
	return s.publicURL + "/" + key
}

// ---------------------------------------------------------------------------

func (s *ProjectService) downloadURL(fileID uuid.UUID) string {
	return s.baseURL + "/api/v1/files/" + fileID.String() + "/download"
}

func (s *ProjectService) queryReleases(ctx context.Context, where string, args ...any) ([]models.Release, error) {
	rows, _ := s.db.Query(ctx,
		`SELECT id, version, title, notes, created_at FROM releases `+where+` ORDER BY created_at DESC`, args...)
	rels, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (models.Release, error) {
		r := models.Release{Files: []models.ReleaseFile{}}
		return r, row.Scan(&r.ID, &r.Version, &r.Title, &r.Notes, &r.CreatedAt)
	})
	if err != nil || len(rels) == 0 {
		return []models.Release{}, err
	}

	ids := make([]uuid.UUID, len(rels))
	byID := make(map[uuid.UUID]*models.Release, len(rels))
	for i := range rels {
		ids[i] = rels[i].ID
		byID[rels[i].ID] = &rels[i]
	}
	rows, _ = s.db.Query(ctx,
		`SELECT id, release_id, filename, object_key, content_type, size_bytes, download_count, created_at
		   FROM release_files WHERE release_id = ANY($1) ORDER BY filename`, ids)
	var f models.ReleaseFile
	_, err = pgx.ForEachRow(rows,
		[]any{&f.ID, &f.ReleaseID, &f.Filename, &f.Key, &f.ContentType, &f.SizeBytes, &f.DownloadCount, &f.CreatedAt},
		func() error {
			f.DownloadURL = s.downloadURL(f.ID)
			r := byID[f.ReleaseID]
			r.Files = append(r.Files, f)
			return nil
		})
	return rels, err
}

// deleteReturningKeys collects storage keys and deletes the parent row in one transaction.
func (s *ProjectService) deleteReturningKeys(ctx context.Context, keysSQL, deleteSQL string, id uuid.UUID) ([]string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	rows, _ := tx.Query(ctx, keysSQL, id)
	keys, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, deleteSQL, id); err != nil {
		return nil, err
	}
	return keys, tx.Commit(ctx)
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
