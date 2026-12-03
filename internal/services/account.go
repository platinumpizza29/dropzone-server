package services

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/platinumpizza29/dropzone-server/internal/models"
)

var (
	ErrWrongPassword = errors.New("password is incorrect")
	ErrNoPassword    = errors.New("this account has no password; set one in account settings first")
)

type ProfilePatch struct {
	Username    *string
	DisplayName *string
	Bio         *string
}

// PublicProfile returns what anyone may see about a user (never the email).
func (s *AuthService) PublicProfile(ctx context.Context, username string) (*models.PublicProfile, error) {
	var p models.PublicProfile
	err := s.db.QueryRow(ctx,
		`SELECT u.id, u.username, u.display_name, u.avatar_url, u.bio, u.created_at,
		        (SELECT count(*) FROM projects WHERE owner_id = u.id)
		   FROM users u WHERE lower(u.username) = lower($1)`, username,
	).Scan(&p.ID, &p.Username, &p.DisplayName, &p.AvatarURL, &p.Bio, &p.CreatedAt, &p.ProjectCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return &p, err
}

// UpdateProfile changes the given fields. An empty display name or bio clears it.
func (s *AuthService) UpdateProfile(ctx context.Context, userID uuid.UUID, in ProfilePatch) (*models.User, error) {
	user, err := models.ScanUser(s.db.QueryRow(ctx,
		`UPDATE users SET username = COALESCE($2, username),
		        display_name = CASE WHEN $3::text IS NULL THEN display_name ELSE NULLIF($3, '') END,
		        bio          = CASE WHEN $4::text IS NULL THEN bio ELSE NULLIF($4, '') END,
		        updated_at = now()
		  WHERE id = $1 RETURNING `+models.UserColumns,
		userID, in.Username, in.DisplayName, in.Bio))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	if err != nil {
		return nil, mapUniqueViolation(err)
	}
	return user, nil
}

// SetAvatar stores the new avatar URL (nil clears it) and returns the previous one.
func (s *AuthService) SetAvatar(ctx context.Context, userID uuid.UUID, url *string) (old *string, err error) {
	err = s.db.QueryRow(ctx,
		`UPDATE users u SET avatar_url = $2, updated_at = now()
		   FROM users prev WHERE u.id = $1 AND prev.id = u.id
		 RETURNING prev.avatar_url`, userID, url).Scan(&old)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return old, err
}

// ChangePassword sets a new password and logs out every other session.
// Accounts created through OAuth have no password and may set one without the current one.
func (s *AuthService) ChangePassword(ctx context.Context, userID, keepSessionID uuid.UUID, current, next string) error {
	user, err := s.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if user.PasswordHash != nil {
		if err := s.checkPassword(user, current); err != nil {
			return err
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(next), s.cfg.BcryptCost)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1`, userID, string(hash)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`,
		userID, keepSessionID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ChangeEmail requires the password and marks the new email as unverified.
func (s *AuthService) ChangeEmail(ctx context.Context, userID uuid.UUID, email, password string) (*models.User, error) {
	if err := s.VerifyPassword(ctx, userID, password); err != nil {
		return nil, err
	}
	user, err := models.ScanUser(s.db.QueryRow(ctx,
		`UPDATE users SET email = $2,
		        email_verified_at = CASE WHEN lower(email) = lower($2) THEN email_verified_at END,
		        updated_at = now()
		  WHERE id = $1 RETURNING `+models.UserColumns, userID, email))
	if err != nil {
		return nil, mapUniqueViolation(err)
	}
	return user, nil
}

// VerifyPassword checks the user's current password. Used before risky changes.
func (s *AuthService) VerifyPassword(ctx context.Context, userID uuid.UUID, password string) error {
	user, err := s.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	return s.checkPassword(user, password)
}

func (s *AuthService) checkPassword(user *models.User, password string) error {
	if user.PasswordHash == nil {
		return ErrNoPassword
	}
	if bcrypt.CompareHashAndPassword([]byte(*user.PasswordHash), []byte(password)) != nil {
		return ErrWrongPassword
	}
	return nil
}
