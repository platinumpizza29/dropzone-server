package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/platinumpizza29/dropzone-server/internal/config"
	"github.com/platinumpizza29/dropzone-server/internal/models"
	"github.com/platinumpizza29/dropzone-server/internal/utils"
)

var (
	ErrEmailTaken           = errors.New("email is already registered")
	ErrUsernameTaken        = errors.New("username is already taken")
	ErrInvalidCredentials   = errors.New("invalid email or password")
	ErrInvalidRefreshToken  = errors.New("invalid or expired refresh token")
	ErrInvalidAccessToken   = errors.New("invalid or expired access token")
	ErrUserNotFound         = errors.New("user not found")
	ErrOAuthNoVerifiedEmail = errors.New("the provider did not return a verified email")
)

type AuthService struct {
	db        *pgxpool.Pool
	cfg       config.AuthConfig
	dummyHash []byte
}

func NewAuthService(db *pgxpool.Pool, cfg config.AuthConfig) (*AuthService, error) {
	// Used to keep login timing the same whether or not the email exists.
	dummy, err := bcrypt.GenerateFromPassword([]byte("dropzone-timing-dummy"), cfg.BcryptCost)
	if err != nil {
		return nil, err
	}
	return &AuthService{db: db, cfg: cfg, dummyHash: dummy}, nil
}

// SessionMeta describes the client creating or refreshing a session.
type SessionMeta struct {
	UserAgent string
	IP        string
}

type TokenPair struct {
	TokenType             string    `json:"token_type"`
	AccessToken           string    `json:"access_token"`
	AccessTokenExpiresAt  time.Time `json:"access_token_expires_at"`
	RefreshToken          string    `json:"refresh_token"`
	RefreshTokenExpiresAt time.Time `json:"refresh_token_expires_at"`
}

type AuthResult struct {
	User   *models.User `json:"user"`
	Tokens TokenPair    `json:"tokens"`
}

type RegisterInput struct {
	Email       string
	Username    string
	Password    string
	DisplayName string
}

// ---------------------------------------------------------------------------
// Email + password
// ---------------------------------------------------------------------------

func (s *AuthService) Register(ctx context.Context, in RegisterInput, meta SessionMeta) (*AuthResult, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), s.cfg.BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	row := s.db.QueryRow(ctx,
		`INSERT INTO users (email, username, display_name, password_hash)
		 VALUES ($1, $2, $3, $4)
		 RETURNING `+models.UserColumns,
		in.Email, in.Username, nullIfEmpty(in.DisplayName), string(hash))
	user, err := models.ScanUser(row)
	if err != nil {
		return nil, mapUniqueViolation(err)
	}
	return s.startSession(ctx, user, meta)
}

func (s *AuthService) Login(ctx context.Context, email, password string, meta SessionMeta) (*AuthResult, error) {
	row := s.db.QueryRow(ctx,
		`SELECT `+models.UserColumns+` FROM users WHERE lower(email) = lower($1)`, email)
	user, err := models.ScanUser(row)
	if errors.Is(err, pgx.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword(s.dummyHash, []byte(password))
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	if user.PasswordHash == nil {
		// OAuth-only account: no password set.
		_ = bcrypt.CompareHashAndPassword(s.dummyHash, []byte(password))
		return nil, ErrInvalidCredentials
	}
	if bcrypt.CompareHashAndPassword([]byte(*user.PasswordHash), []byte(password)) != nil {
		return nil, ErrInvalidCredentials
	}
	return s.startSession(ctx, user, meta)
}

// ---------------------------------------------------------------------------
// OAuth (GitHub etc.) — called by provider handlers once they have verified
// the user's identity with the provider.
// ---------------------------------------------------------------------------

// LoginWithOAuth signs in the user linked to the identity, links the identity to
// an existing account with the same email, or creates a new account.
func (s *AuthService) LoginWithOAuth(ctx context.Context, id models.OAuthIdentity, meta SessionMeta) (*AuthResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	// 1. Already linked?
	user, err := models.ScanUser(tx.QueryRow(ctx,
		`SELECT `+prefixed("u", models.UserColumns)+`
		   FROM oauth_accounts oa JOIN users u ON u.id = oa.user_id
		  WHERE oa.provider = $1 AND oa.provider_user_id = $2`,
		id.Provider, id.ProviderUserID))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	if user == nil {
		if !id.EmailVerified || id.Email == "" {
			return nil, ErrOAuthNoVerifiedEmail
		}

		// 2. Existing account with the same email -> link it.
		user, err = models.ScanUser(tx.QueryRow(ctx,
			`SELECT `+models.UserColumns+` FROM users WHERE lower(email) = lower($1) FOR UPDATE`, id.Email))
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}

		if user != nil && user.EmailVerifiedAt == nil {
			// The provider proved this person owns the email, but nobody proved it for
			// the local account. Someone may have registered it first to hijack the
			// account later, so drop the password and all sessions before linking.
			user, err = models.ScanUser(tx.QueryRow(ctx,
				`UPDATE users SET email_verified_at = now(), password_hash = NULL, updated_at = now()
				  WHERE id = $1 RETURNING `+models.UserColumns, user.ID))
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx,
				`UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, user.ID); err != nil {
				return nil, err
			}
		}

		// 3. Brand new user.
		if user == nil {
			username, err := pickUsername(ctx, tx, id.ProviderUsername)
			if err != nil {
				return nil, err
			}
			user, err = models.ScanUser(tx.QueryRow(ctx,
				`INSERT INTO users (email, username, display_name, avatar_url, email_verified_at)
				 VALUES ($1, $2, $3, $4, now())
				 RETURNING `+models.UserColumns,
				id.Email, username, nullIfEmpty(id.DisplayName), nullIfEmpty(id.AvatarURL)))
			if err != nil {
				return nil, mapUniqueViolation(err)
			}
		}

		if _, err := tx.Exec(ctx,
			`INSERT INTO oauth_accounts (user_id, provider, provider_user_id, provider_username)
			 VALUES ($1, $2, $3, $4)`,
			user.ID, id.Provider, id.ProviderUserID, nullIfEmpty(id.ProviderUsername)); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.startSession(ctx, user, meta)
}

// pickUsername uses the provider's username if it is valid and free, otherwise
// adds a random suffix (e.g. "octocat-4821").
func pickUsername(ctx context.Context, tx pgx.Tx, login string) (string, error) {
	base := strings.TrimRight(login[:min(len(login), 27)], "-_")
	candidates := []string{login}
	for range 5 {
		candidates = append(candidates, fmt.Sprintf("%s-%04d", base, mrand.IntN(10000)))
	}
	for _, c := range candidates {
		if utils.ValidateUsername(c) != "" {
			continue
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))`, c).Scan(&taken); err != nil {
			return "", err
		}
		if !taken {
			return c, nil
		}
	}
	return "", fmt.Errorf("could not find a free username for %q", login)
}

// ---------------------------------------------------------------------------
// Sessions / tokens
// ---------------------------------------------------------------------------

// Refresh rotates the refresh token and issues a new access token.
func (s *AuthService) Refresh(ctx context.Context, refreshToken string, meta SessionMeta) (*AuthResult, error) {
	if refreshToken == "" {
		return nil, ErrInvalidRefreshToken
	}
	newToken, newHash, err := newRefreshToken()
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().Add(s.cfg.RefreshTokenTTL)

	var sessionID, userID uuid.UUID
	err = s.db.QueryRow(ctx,
		`UPDATE sessions
		    SET refresh_token_hash = $1, expires_at = $2, last_used_at = now(),
		        user_agent = $3, ip = $4
		  WHERE refresh_token_hash = $5 AND revoked_at IS NULL AND expires_at > now()
		  RETURNING id, user_id`,
		newHash, expiresAt, meta.UserAgent, meta.IP, hashToken(refreshToken),
	).Scan(&sessionID, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}

	user, err := s.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	access, accessExp, err := s.issueAccessToken(user.ID, sessionID)
	if err != nil {
		return nil, err
	}
	return &AuthResult{User: user, Tokens: TokenPair{
		TokenType: "Bearer", AccessToken: access, AccessTokenExpiresAt: accessExp,
		RefreshToken: newToken, RefreshTokenExpiresAt: expiresAt,
	}}, nil
}

// Logout revokes the session owning the given refresh token. Unknown tokens are ignored.
func (s *AuthService) Logout(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return nil
	}
	_, err := s.db.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE refresh_token_hash = $1 AND revoked_at IS NULL`,
		hashToken(refreshToken))
	return err
}

// LogoutAll revokes every active session for a user.
func (s *AuthService) LogoutAll(ctx context.Context, userID uuid.UUID) error {
	_, err := s.db.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

func (s *AuthService) GetUser(ctx context.Context, id uuid.UUID) (*models.User, error) {
	user, err := models.ScanUser(s.db.QueryRow(ctx,
		`SELECT `+models.UserColumns+` FROM users WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return user, err
}

type AccessClaims struct {
	SessionID string `json:"sid"`
	jwt.RegisteredClaims
}

// ParseAccessToken validates a JWT access token and returns the user and session IDs.
func (s *AuthService) ParseAccessToken(token string) (userID, sessionID uuid.UUID, err error) {
	var claims AccessClaims
	_, err = jwt.ParseWithClaims(token, &claims,
		func(t *jwt.Token) (any, error) { return s.cfg.JWTSecret, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(s.cfg.JWTIssuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrInvalidAccessToken
	}
	if userID, err = uuid.Parse(claims.Subject); err != nil {
		return uuid.Nil, uuid.Nil, ErrInvalidAccessToken
	}
	if sessionID, err = uuid.Parse(claims.SessionID); err != nil {
		return uuid.Nil, uuid.Nil, ErrInvalidAccessToken
	}
	return userID, sessionID, nil
}

func (s *AuthService) startSession(ctx context.Context, user *models.User, meta SessionMeta) (*AuthResult, error) {
	refresh, refreshHash, err := newRefreshToken()
	if err != nil {
		return nil, err
	}
	refreshExp := time.Now().Add(s.cfg.RefreshTokenTTL)

	var sessionID uuid.UUID
	err = s.db.QueryRow(ctx,
		`INSERT INTO sessions (user_id, refresh_token_hash, user_agent, ip, expires_at)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		user.ID, refreshHash, meta.UserAgent, meta.IP, refreshExp,
	).Scan(&sessionID)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	access, accessExp, err := s.issueAccessToken(user.ID, sessionID)
	if err != nil {
		return nil, err
	}
	return &AuthResult{User: user, Tokens: TokenPair{
		TokenType: "Bearer", AccessToken: access, AccessTokenExpiresAt: accessExp,
		RefreshToken: refresh, RefreshTokenExpiresAt: refreshExp,
	}}, nil
}

func (s *AuthService) issueAccessToken(userID, sessionID uuid.UUID) (string, time.Time, error) {
	now := time.Now()
	exp := now.Add(s.cfg.AccessTokenTTL)
	claims := AccessClaims{
		SessionID: sessionID.String(),
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID.String(),
			Issuer:    s.cfg.JWTIssuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.cfg.JWTSecret)
	return signed, exp, err
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func newRefreshToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashToken(token), nil
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func mapUniqueViolation(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		switch pgErr.ConstraintName {
		case "users_email_key":
			return ErrEmailTaken
		case "users_username_key":
			return ErrUsernameTaken
		}
	}
	return err
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func prefixed(alias, cols string) string {
	parts := strings.Split(cols, ", ")
	for i, p := range parts {
		parts[i] = alias + "." + p
	}
	return strings.Join(parts, ", ")
}
