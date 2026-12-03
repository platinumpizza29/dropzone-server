package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/joho/godotenv"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/db"
	"github.com/platinumpizza29/dropzone-server/internal/services"
)

func TestSafeRedirect(t *testing.T) {
	for in, want := range map[string]string{
		"/dashboard":         "/dashboard",
		"/p/x?tab=files":     "/p/x?tab=files",
		"":                   "/",
		"//evil.com":         "/",
		`/\evil.com`:         "/",
		"https://evil.com/x": "/",
	} {
		if got := safeRedirect(in); got != want {
			t.Errorf("safeRedirect(%q) = %q, want %q", in, got, want)
		}
	}
}

// fakeGitHub serves the three GitHub endpoints the login flow uses.
type fakeGitHub struct {
	id, login, email string
	verified         bool
}

func (f *fakeGitHub) server() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("code") != "good-code" || r.Form.Get("client_secret") != "test-secret" {
			json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code"})
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"access_token": "gh-token"})
	})
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"id": json.Number(f.id), "login": f.login, "name": "Octo Cat", "avatar_url": "https://avatars.example/x.png"})
	})
	mux.HandleFunc("GET /user/emails", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]any{
			{"email": "secondary-" + f.login + "@e2e.test", "primary": false, "verified": f.verified},
			{"email": f.email, "primary": true, "verified": f.verified},
		})
	})
	return httptest.NewServer(mux)
}

// TestGitHubLogin runs the full flow against the real database from .env.
func TestGitHubLogin(t *testing.T) {
	_ = godotenv.Load("../../.env")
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

	cfg.GitHub.ClientID, cfg.GitHub.ClientSecret = "test-client", "test-secret"
	cfg.FrontendURL = "http://front.test"
	authSvc, err := services.NewAuthService(pool, cfg.Auth)
	if err != nil {
		t.Fatal(err)
	}

	gh := &fakeGitHub{id: "900001", login: "ghtester", email: "ghtester@e2e.test", verified: true}
	srv := gh.server()
	defer srv.Close()
	h := NewGitHubHandler(authSvc, cfg)
	h.authorizeURL, h.tokenURL, h.apiURL = srv.URL+"/authorize", srv.URL+"/token", srv.URL

	// login runs Start then Callback and returns the final redirect and refresh cookie.
	login := func(code string, tamperState bool) (string, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.Start(rec, httptest.NewRequest("GET", "/api/v1/auth/github?redirect=/dashboard", nil))
		loc, _ := url.Parse(rec.Header().Get("Location"))
		if !strings.HasPrefix(loc.String(), srv.URL+"/authorize") || loc.Query().Get("client_id") != "test-client" {
			t.Fatalf("bad authorize redirect: %s", loc)
		}
		state := loc.Query().Get("state")
		if tamperState {
			state = "forged"
		}
		req := httptest.NewRequest("GET", "/api/v1/auth/github/callback?code="+code+"&state="+state, nil)
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		rec = httptest.NewRecorder()
		h.Callback(rec, req)
		refresh := ""
		for _, c := range rec.Result().Cookies() {
			if c.Name == refreshCookieName {
				refresh = c.Value
			}
		}
		return rec.Header().Get("Location"), refresh
	}
	userCount := func(email string) (n int) {
		pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = $1`, email).Scan(&n)
		return
	}

	t.Run("new user", func(t *testing.T) {
		loc, refresh := login("good-code", false)
		if loc != "http://front.test/dashboard" || refresh == "" {
			t.Fatalf("got redirect %q, refresh set=%v", loc, refresh != "")
		}
		var username string
		var verified bool
		pool.QueryRow(ctx, `SELECT username, email_verified_at IS NOT NULL FROM users WHERE email = $1`, gh.email).Scan(&username, &verified)
		if username != "ghtester" || !verified {
			t.Fatalf("username=%q verified=%v", username, verified)
		}
		// The refresh cookie must work for POST /auth/refresh.
		if _, err := authSvc.Refresh(ctx, refresh, services.SessionMeta{}); err != nil {
			t.Fatal("refresh with GitHub session failed:", err)
		}
	})

	t.Run("same GitHub account logs into same user", func(t *testing.T) {
		gh.email = "changed-on-github@e2e.test"
		defer func() { gh.email = "ghtester@e2e.test" }()
		if loc, _ := login("good-code", false); loc != "http://front.test/dashboard" {
			t.Fatal(loc)
		}
		if userCount("ghtester@e2e.test") != 1 || userCount("changed-on-github@e2e.test") != 0 {
			t.Fatal("expected login into the existing linked user")
		}
	})

	t.Run("forged state is rejected", func(t *testing.T) {
		if loc, refresh := login("good-code", true); loc != "http://front.test/login?error=invalid_state" || refresh != "" {
			t.Fatal(loc)
		}
	})

	t.Run("bad code", func(t *testing.T) {
		if loc, _ := login("bad-code", false); loc != "http://front.test/login?error=github_failed" {
			t.Fatal(loc)
		}
	})

	t.Run("taken username gets a suffix", func(t *testing.T) {
		*gh = fakeGitHub{id: "900002", login: "GHTESTER", email: "other@e2e.test", verified: true}
		login("good-code", false)
		var username string
		pool.QueryRow(ctx, `SELECT username FROM users WHERE email = 'other@e2e.test'`).Scan(&username)
		if !strings.HasPrefix(username, "GHTESTER-") || len(username) != len("GHTESTER-0000") {
			t.Fatalf("username = %q", username)
		}
	})

	t.Run("pre-registered unverified account is secured on link", func(t *testing.T) {
		attacker, err := authSvc.Register(ctx, services.RegisterInput{Email: "victim@e2e.test", Username: "squatter", Password: "attackerpass1"}, services.SessionMeta{})
		if err != nil {
			t.Fatal(err)
		}
		*gh = fakeGitHub{id: "900003", login: "victim", email: "victim@e2e.test", verified: true}
		if loc, _ := login("good-code", false); loc != "http://front.test/dashboard" {
			t.Fatal(loc)
		}
		if _, err := authSvc.Login(ctx, "victim@e2e.test", "attackerpass1", services.SessionMeta{}); err == nil {
			t.Fatal("attacker's password still works")
		}
		if _, err := authSvc.Refresh(ctx, attacker.Tokens.RefreshToken, services.SessionMeta{}); err == nil {
			t.Fatal("attacker's session still works")
		}
		if userCount("victim@e2e.test") != 1 {
			t.Fatal("expected the existing account to be linked, not duplicated")
		}
	})

	t.Run("no verified email", func(t *testing.T) {
		*gh = fakeGitHub{id: "900004", login: "noemail", email: "noemail@e2e.test", verified: false}
		if loc, _ := login("good-code", false); loc != "http://front.test/login?error=github_no_verified_email" {
			t.Fatal(loc)
		}
	})
}
