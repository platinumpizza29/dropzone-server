package models

import (
	"time"

	"github.com/google/uuid"
)

type Project struct {
	ID            uuid.UUID      `json:"id"`
	OwnerID       uuid.UUID      `json:"owner_id"`
	OwnerUsername string         `json:"owner_username"`
	Slug          string         `json:"slug"`
	Name          string         `json:"name"`
	Summary       string         `json:"summary"`
	Description   string         `json:"description"`
	RepoURL       string         `json:"repo_url"`
	License       string         `json:"license"`
	Category      string         `json:"category"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	Images        []ProjectImage `json:"images,omitempty"`
}

type ProjectImage struct {
	ID          uuid.UUID `json:"id"`
	Key         string    `json:"-"`
	URL         string    `json:"url"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	CreatedAt   time.Time `json:"created_at"`
}

type Release struct {
	ID        uuid.UUID     `json:"id"`
	Version   string        `json:"version"`
	Title     string        `json:"title"`
	Notes     string        `json:"notes"`
	CreatedAt time.Time     `json:"created_at"`
	Files     []ReleaseFile `json:"files"`
}

type ReleaseFile struct {
	ID            uuid.UUID `json:"id"`
	ReleaseID     uuid.UUID `json:"-"`
	Filename      string    `json:"filename"`
	Key           string    `json:"-"`
	DownloadURL   string    `json:"download_url"`
	ContentType   string    `json:"content_type"`
	SizeBytes     int64     `json:"size_bytes"`
	DownloadCount int64     `json:"download_count"`
	CreatedAt     time.Time `json:"created_at"`
}

// Pipeline is a project's GitHub release-import settings.
type Pipeline struct {
	ProjectID          uuid.UUID `json:"-"`
	Enabled            bool      `json:"enabled"`
	TagPattern         string    `json:"tag_pattern"`
	IncludePrereleases bool      `json:"include_prereleases"`
	WebhookSecret      string    `json:"webhook_secret"`
	WebhookURL         string    `json:"webhook_url"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// PipelineEvent is one entry in a project's pipeline audit log.
type PipelineEvent struct {
	ID         uuid.UUID  `json:"id"`
	Source     string     `json:"source"`
	Event      string     `json:"event"`
	Tag        string     `json:"tag"`
	Status     string     `json:"status"`
	Message    string     `json:"message"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
}
