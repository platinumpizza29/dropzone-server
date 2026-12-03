package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

type TokenParser interface {
	ParseAccessToken(token string) (userID, sessionID uuid.UUID, err error)
}

type ctxKey int

const authKey ctxKey = iota

type AuthInfo struct {
	UserID    uuid.UUID
	SessionID uuid.UUID
}

// RequireAuth rejects requests without a valid "Authorization: Bearer <token>" header.
func RequireAuth(tp TokenParser) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			info, ok := authenticate(tp, r)
			if !ok {
				utils.WriteError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid access token")
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), authKey, info)))
		})
	}
}

// OptionalAuth attaches the user if a valid token is present, but never rejects.
// Useful for public pages that show extra info to logged-in users.
func OptionalAuth(tp TokenParser) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if info, ok := authenticate(tp, r); ok {
				r = r.WithContext(context.WithValue(r.Context(), authKey, info))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Auth returns the authenticated user for the request, if any.
func Auth(ctx context.Context) (AuthInfo, bool) {
	info, ok := ctx.Value(authKey).(AuthInfo)
	return info, ok
}

func authenticate(tp TokenParser, r *http.Request) (AuthInfo, bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return AuthInfo{}, false
	}
	userID, sessionID, err := tp.ParseAccessToken(strings.TrimSpace(token))
	if err != nil {
		return AuthInfo{}, false
	}
	return AuthInfo{UserID: userID, SessionID: sessionID}, true
}
