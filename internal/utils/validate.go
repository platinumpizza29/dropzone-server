package utils

import (
	"fmt"
	"net/mail"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{1,30})[a-zA-Z0-9]$`)

// Names that would clash with site routes like /about or /api.
var reservedUsernames = map[string]bool{
	"admin": true, "administrator": true, "api": true, "auth": true, "login": true,
	"logout": true, "register": true, "signup": true, "settings": true, "about": true,
	"help": true, "support": true, "dropzone": true, "root": true, "system": true,
	"projects": true, "users": true, "u": true, "p": true, "static": true, "assets": true,
	"new": true, "search": true, "explore": true, "me": true,
}

func NormalizeEmail(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func ValidateEmail(email string) string {
	if email == "" {
		return "is required"
	}
	if len(email) > 254 {
		return "is too long"
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || !strings.Contains(email[strings.LastIndex(email, "@"):], ".") {
		return "is not a valid email address"
	}
	return ""
}

func ValidateUsername(u string) string {
	if u == "" {
		return "is required"
	}
	if !usernameRe.MatchString(u) {
		return "must be 3-32 characters: letters, numbers, - or _, starting and ending with a letter or number"
	}
	if reservedUsernames[strings.ToLower(u)] {
		return "is reserved"
	}
	return ""
}

func ValidatePassword(p string) string {
	switch {
	case p == "":
		return "is required"
	case utf8.RuneCountInString(p) < 8:
		return "must be at least 8 characters"
	case len(p) > 72: // bcrypt only uses the first 72 bytes
		return "must be at most 72 bytes"
	}
	return ""
}

func ValidateDisplayName(n string) string {
	if utf8.RuneCountInString(n) > 64 {
		return "must be at most 64 characters"
	}
	return ""
}

var slugRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{1,62})[a-z0-9]$`)

// ValidateSlug expects an already-lowercased slug.
func ValidateSlug(s string) string {
	if s == "" {
		return "is required"
	}
	if !slugRe.MatchString(s) {
		return "must be 3-64 characters: lowercase letters, numbers or -, starting and ending with a letter or number"
	}
	if reservedUsernames[s] {
		return "is reserved"
	}
	return ""
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

func ValidateVersion(v string) string {
	if v == "" {
		return "is required"
	}
	if !versionRe.MatchString(v) {
		return "must be 1-64 characters: letters, numbers, . _ + or -, starting with a letter or number"
	}
	return ""
}

func ValidateMaxLen(s string, max int) string {
	if utf8.RuneCountInString(s) > max {
		return fmt.Sprintf("must be at most %d characters", max)
	}
	return ""
}

var unsafeFilenameChars = regexp.MustCompile(`[^A-Za-z0-9._+-]+`)

// SanitizeFilename turns a user-supplied filename into one that is safe in a
// storage key and URL. Returns "" if nothing usable is left.
func SanitizeFilename(name string) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.Trim(unsafeFilenameChars.ReplaceAllString(name, "_"), "._")
	if len(name) > 200 {
		ext := path.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		name = name[:200-len(ext)] + ext
	}
	return name
}
