-- +goose Up
ALTER TABLE projects
    ADD COLUMN repo_url TEXT NOT NULL DEFAULT '', -- e.g. https://github.com/owner/repo
    ADD COLUMN license  TEXT NOT NULL DEFAULT '', -- SPDX id, e.g. MIT
    ADD COLUMN category TEXT NOT NULL DEFAULT '';

-- One row per project once its pipeline page is opened.
CREATE TABLE project_pipelines (
    project_id          UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    enabled             BOOLEAN NOT NULL DEFAULT false,
    tag_pattern         TEXT NOT NULL DEFAULT 'v*',
    include_prereleases BOOLEAN NOT NULL DEFAULT false,
    webhook_secret      TEXT NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Audit log of webhook deliveries and manual imports.
CREATE TABLE pipeline_events (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    source      TEXT NOT NULL,              -- webhook | manual
    event       TEXT NOT NULL,              -- ping | release.published | import
    tag         TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL,              -- running | success | skipped | failed
    message     TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);
CREATE INDEX pipeline_events_project_idx ON pipeline_events (project_id, created_at DESC);

-- One row per download, for analytics. Counts before this migration only live in release_files.download_count.
CREATE TABLE download_events (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    file_id    UUID NOT NULL REFERENCES release_files(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    bytes      BIGINT NOT NULL,
    platform   TEXT NOT NULL, -- from the filename: linux | macos | windows | bsd | other
    client     TEXT NOT NULL, -- from the User-Agent: browser | curl | wget | homebrew | ...
    country    TEXT NOT NULL DEFAULT '', -- ISO code; only set behind Cloudflare (CF-IPCountry)
    referrer   TEXT NOT NULL DEFAULT '', -- host of the Referer header
    ip_hash    TEXT NOT NULL,            -- keyed hash, never the raw IP
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX download_events_project_time_idx ON download_events (project_id, created_at);

-- +goose Down
DROP TABLE download_events;
DROP TABLE pipeline_events;
DROP TABLE project_pipelines;
ALTER TABLE projects DROP COLUMN repo_url, DROP COLUMN license, DROP COLUMN category;
