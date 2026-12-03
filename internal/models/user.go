package models

import (
	"time"

	"github.com/google/uuid"
)

type User struct {
	ID              uuid.UUID  `json:"id"`
	Email           string     `json:"email"`
	Username        string     `json:"username"`
	DisplayName     *string    `json:"display_name"`
	PasswordHash    *string    `json:"-"`
	HasPassword     bool       `json:"has_password"`
	AvatarURL       *string    `json:"avatar_url"`
	Bio             *string    `json:"bio"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// UserColumns is the column list matching ScanUser's field order.
const UserColumns = `id, email, username, display_name, password_hash, avatar_url, bio, email_verified_at, created_at, updated_at`

type Scanner interface {
	Scan(dest ...any) error
}

func ScanUser(row Scanner) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.Username, &u.DisplayName, &u.PasswordHash,
		&u.AvatarURL, &u.Bio, &u.EmailVerifiedAt, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.HasPassword = u.PasswordHash != nil
	return &u, nil
}

const (
	OAuthProviderGitHub = "github"
)

// OAuthIdentity is what an OAuth provider tells us about the user after login.
type OAuthIdentity struct {
	Provider         string
	ProviderUserID   string
	ProviderUsername string
	Email            string
	EmailVerified    bool
	DisplayName      string
	AvatarURL        string
}

// PublicProfile is what anyone can see about a user.
type PublicProfile struct {
	ID           uuid.UUID `json:"id"`
	Username     string    `json:"username"`
	DisplayName  *string   `json:"display_name"`
	AvatarURL    *string   `json:"avatar_url"`
	Bio          *string   `json:"bio"`
	CreatedAt    time.Time `json:"created_at"`
	ProjectCount int       `json:"project_count"`
}
