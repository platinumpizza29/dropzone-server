package handlers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/db"
	"github.com/platinumpizza29/dropzone-server/internal/services"
)

func TestValidSignature(t *testing.T) {
	body := []byte(`{"zen":"hi"}`)
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(body)
	good := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !validSignature("s3cret", body, good) {
		t.Fatal("valid signature rejected")
	}
	for _, bad := range []string{"", "sha256=", "sha1=abc", "sha256=zz", good[:len(good)-2] + "00"} {
		if validSignature("s3cret", body, bad) {
			t.Fatalf("bad signature %q accepted", bad)
		}
	}
	if validSignature("other", body, good) {
		t.Fatal("signature accepted with the wrong secret")
	}
}

// TestPipelineWebhookAndAnalytics runs against the real database from .env.
func TestPipelineWebhookAndAnalytics(t *testing.T) {
	cfg, err := config.Load()
	if err != nil {
		t.Skip("no usable config/.env:", err)
	}
	ctx := context.Background()
	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		t.Skip("database not reachable:", err)
	}
	defer pool.Close()
	if err := db.Migrate(pool); err != nil {
		t.Fatal(err)
	}
	cleanup := func() { pool.Exec(ctx, `DELETE FROM users WHERE email LIKE '%@e2e.test'`) }
	cleanup()
	defer cleanup()

	authSvc, err := services.NewAuthService(pool, cfg.Auth)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := authSvc.Register(ctx, services.RegisterInput{
		Email: "pipeline@e2e.test", Username: "pipeline-e2e", Password: "correct-horse-battery",
	}, services.SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	svc := services.NewProjectService(pool, cfg)
	p, err := svc.Create(ctx, reg.User.ID, services.ProjectInput{
		Slug: "pipeline-e2e", Name: "Pipeline E2E", RepoURL: "https://github.com/octo/tool", License: "MIT", Category: "developer-tools",
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.RepoURL != "https://github.com/octo/tool" || p.License != "MIT" || p.Category != "developer-tools" {
		t.Fatalf("new project fields not saved: %+v", p)
	}
	pl, err := svc.Pipeline(ctx, p.ID)
	if err != nil || pl.Enabled || !strings.HasPrefix(pl.WebhookSecret, "whsec_") {
		t.Fatalf("default pipeline: %+v, err %v", pl, err)
	}

	// No R2: imports must fail cleanly instead of uploading anywhere.
	h := NewProjectHandler(svc, nil, cfg)
	router := chi.NewRouter()
	router.Post("/hooks/github/{projectID}", h.GitHubWebhook)

	send := func(event, secret string, payload any) int {
		t.Helper()
		body, _ := json.Marshal(payload)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		req := httptest.NewRequest("POST", "/hooks/github/"+p.ID.String(), bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", event)
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}
	release := func(repo, tag string, prerelease bool) map[string]any {
		return map[string]any{
			"action":     "published",
			"repository": map[string]any{"full_name": repo},
			"release":    map[string]any{"tag_name": tag, "prerelease": prerelease, "assets": []any{}},
		}
	}
	events := func() int {
		n, _ := svc.PipelineEvents(ctx, p.ID, 100)
		return len(n)
	}
	last := func() (string, string) {
		e, _ := svc.PipelineEvents(ctx, p.ID, 1)
		if len(e) == 0 {
			return "", ""
		}
		return e[0].Status, e[0].Message
	}
	expect := func(name string, code, wantCode int, wantStatus, wantMsg string) {
		t.Helper()
		status, msg := last()
		if code != wantCode || status != wantStatus || !strings.Contains(msg, wantMsg) {
			t.Errorf("%s: got %d %s %q, want %d %s ~%q", name, code, status, msg, wantCode, wantStatus, wantMsg)
		}
	}

	if code := send("ping", "wrong-secret", map[string]any{"zen": "x"}); code != http.StatusUnauthorized || events() != 0 {
		t.Fatalf("bad signature: code %d, events %d", code, events())
	}
	expect("ping", send("ping", pl.WebhookSecret, map[string]any{"zen": "x"}), 200, "success", "signature verified")
	expect("disabled", send("release", pl.WebhookSecret, release("octo/tool", "v1.0.0", false)), 202, "skipped", "turned off")

	enabled, pattern := true, "v*.*.*"
	if err := svc.UpdatePipeline(ctx, p.ID, services.PipelinePatch{Enabled: &enabled, TagPattern: &pattern}); err != nil {
		t.Fatal(err)
	}
	expect("other repo", send("release", pl.WebhookSecret, release("evil/fork", "v1.0.0", false)), 202, "skipped", "came from evil/fork")
	expect("pattern", send("release", pl.WebhookSecret, release("octo/tool", "nightly", false)), 202, "skipped", "does not match")
	expect("prerelease", send("release", pl.WebhookSecret, release("octo/tool", "v1.0.0-rc1", true)), 202, "skipped", "Pre-releases")
	expect("no storage", send("release", pl.WebhookSecret, release("Octo/Tool", "v1.0.0", false)), 202, "failed", "R2")

	before := events()
	created := release("octo/tool", "v1.0.0", false)
	created["action"] = "created"
	if code := send("release", pl.WebhookSecret, created); code != 200 || events() != before {
		t.Fatalf("non-published action should be ignored without logging: code %d", code)
	}

	// --- analytics ---
	rel, err := svc.CreateRelease(ctx, p.ID, "v0.1.0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	mac, err := svc.AddReleaseFile(ctx, rel.ID, "tool-x86_64-apple-darwin.tar.gz", "e2e/mac", "application/octet-stream", 1000)
	if err != nil {
		t.Fatal(err)
	}
	linux, err := svc.AddReleaseFile(ctx, rel.ID, "tool_amd64.deb", "e2e/linux", "application/octet-stream", 2000)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []struct {
		file *uuid.UUID
		meta services.DownloadMeta
	}{
		{&mac.ID, services.DownloadMeta{UserAgent: "curl/8.0", IPHash: "ip-a"}},
		{&mac.ID, services.DownloadMeta{UserAgent: "Mozilla/5.0 (Macintosh)", Referer: "https://github.com/octo/tool", Country: "DE", IPHash: "ip-b"}},
		{&linux.ID, services.DownloadMeta{UserAgent: "curl/8.0", IPHash: "ip-a"}},
	} {
		if _, err := svc.RecordDownload(ctx, *d.file, d.meta); err != nil {
			t.Fatal(err)
		}
	}

	for _, scope := range []struct {
		name      string
		projectID *uuid.UUID
	}{{"all projects", nil}, {"one project", &p.ID}} {
		name := scope.name
		a, err := svc.Analytics(ctx, reg.User.ID, scope.projectID, 30)
		if err != nil {
			t.Fatal(name, err)
		}
		count := func(cs []services.Count, key string) int64 {
			for _, c := range cs {
				if c.Key == key {
					return c.Count
				}
			}
			return 0
		}
		var daily int64
		for _, d := range a.Daily {
			daily += d.Downloads
		}
		if a.Downloads != 3 || a.UniqueIPs != 2 || a.Bytes != 4000 {
			t.Errorf("%s: totals %d downloads, %d ips, %d bytes", name, a.Downloads, a.UniqueIPs, a.Bytes)
		}
		if daily != 3 || len(a.Daily) < 30 {
			t.Errorf("%s: daily sum %d over %d days", name, daily, len(a.Daily))
		}
		if count(a.Platforms, "macos") != 2 || count(a.Platforms, "linux") != 1 {
			t.Errorf("%s: platforms %+v", name, a.Platforms)
		}
		if count(a.Clients, "curl") != 2 || count(a.Clients, "browser") != 1 {
			t.Errorf("%s: clients %+v", name, a.Clients)
		}
		if count(a.Referrers, "github.com") != 1 || count(a.Countries, "DE") != 1 {
			t.Errorf("%s: referrers %+v countries %+v", name, a.Referrers, a.Countries)
		}
		if len(a.Projects) != 1 || a.Projects[0].Downloads != 3 {
			t.Errorf("%s: projects %+v", name, a.Projects)
		}
		// The failed webhook import stopped before creating v1.0.0, so only v0.1.0 exists.
		if len(a.Releases) != 1 || a.Releases[0].Version != "v0.1.0" {
			t.Errorf("%s: releases %+v", name, a.Releases)
		}
	}
}

func TestFetchGitHubReleaseSendsTokenOnlyWhenSet(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.Write([]byte(`{"tag_name":"v1"}`))
	}))
	defer srv.Close()
	old := githubAPIBase
	githubAPIBase = srv.URL
	defer func() { githubAPIBase = old }()

	for token, want := range map[string]string{"": "", "abc": "Bearer abc"} {
		if _, _, err := fetchGitHubRelease(context.Background(), "/repos/o/r/releases/latest", token); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("token %q: Authorization = %q, want %q", token, got, want)
		}
	}
}
