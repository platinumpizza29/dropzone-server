package services

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DownloadMeta is what we keep about one download request. The handler fills
// it; the raw IP never reaches the database (only IPHash does).
type DownloadMeta struct {
	UserAgent string
	Referer   string
	Country   string // ISO code from CF-IPCountry, or ""
	IPHash    string
}

// ---------------------------------------------------------------------------
// Classification (pure, unit-tested)
// ---------------------------------------------------------------------------

var platformPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	// Order matters: "darwin" contains "win", so macOS is checked before Windows.
	{"macos", regexp.MustCompile(`(?i)(darwin|macos|mac-?os|osx|apple|\.dmg$|\.pkg$)`)},
	{"windows", regexp.MustCompile(`(?i)(windows|win32|win64|[-_.]win[-_.]|\.exe$|\.msi$|\.msix$)`)},
	{"linux", regexp.MustCompile(`(?i)(linux|\.deb$|\.rpm$|\.appimage$|musl|gnu)`)},
	{"bsd", regexp.MustCompile(`(?i)(freebsd|openbsd|netbsd)`)},
}

// PlatformOf guesses the target OS from a release file name.
func PlatformOf(filename string) string {
	for _, p := range platformPatterns {
		if p.re.MatchString(filename) {
			return p.name
		}
	}
	return "other"
}

// ClientOf buckets a User-Agent into the tool that made the request.
func ClientOf(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case l == "":
		return "unknown"
	case strings.Contains(l, "homebrew"):
		return "homebrew"
	case strings.HasPrefix(l, "curl/"):
		return "curl"
	case strings.HasPrefix(l, "wget/"):
		return "wget"
	case strings.Contains(l, "powershell"):
		return "powershell"
	case strings.Contains(l, "github-actions") || strings.Contains(l, "gitlab-runner"):
		return "ci"
	case strings.HasPrefix(l, "go-http-client"), strings.HasPrefix(l, "python"),
		strings.HasPrefix(l, "node"), strings.Contains(l, "okhttp"), strings.HasPrefix(l, "java"):
		return "script"
	case strings.Contains(l, "bot") || strings.Contains(l, "spider") || strings.Contains(l, "crawl"):
		return "bot"
	case strings.HasPrefix(l, "mozilla/"):
		return "browser"
	}
	return "other"
}

// ReferrerHost keeps only the host of a Referer header ("" for none or junk).
func ReferrerHost(ref string) string {
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

type Count struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

type DayPoint struct {
	Date      string `json:"date"` // YYYY-MM-DD (UTC)
	Downloads int64  `json:"downloads"`
	Bytes     int64  `json:"bytes"`
}

type Milestone struct {
	Project   string    `json:"project"`
	Version   string    `json:"version"`
	CreatedAt time.Time `json:"created_at"`
}

type ProjectCount struct {
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	Downloads int64  `json:"downloads"`
	Bytes     int64  `json:"bytes"`
}

type Analytics struct {
	Days              int            `json:"days"`
	From              time.Time      `json:"from"`
	To                time.Time      `json:"to"`
	Downloads         int64          `json:"downloads"`
	PreviousDownloads int64          `json:"previous_downloads"` // same-length period before From
	UniqueIPs         int64          `json:"unique_ips"`
	Bytes             int64          `json:"bytes"`
	Daily             []DayPoint     `json:"daily"`
	Platforms         []Count        `json:"platforms"`
	Clients           []Count        `json:"clients"`
	Countries         []Count        `json:"countries"`
	Referrers         []Count        `json:"referrers"`
	Projects          []ProjectCount `json:"projects"`
	Releases          []Milestone    `json:"releases"`
}

// Analytics reports downloads of the owner's projects (or one of them when
// projectID is set) over the last `days` days.
func (s *ProjectService) Analytics(ctx context.Context, ownerID uuid.UUID, projectID *uuid.UUID, days int) (*Analytics, error) {
	to := time.Now().UTC()
	from := to.AddDate(0, 0, -days)
	a := &Analytics{Days: days, From: from, To: to}

	// $1 owner, $2 optional project, $3 from, $4 to
	scope := `project_id IN (SELECT id FROM projects WHERE owner_id = $1)
	          AND ($2::uuid IS NULL OR project_id = $2)
	          AND created_at >= $3 AND created_at < $4`
	args := []any{ownerID, projectID, from, to}

	err := s.db.QueryRow(ctx,
		`SELECT count(*), count(DISTINCT ip_hash), COALESCE(sum(bytes), 0) FROM download_events WHERE `+scope,
		args...).Scan(&a.Downloads, &a.UniqueIPs, &a.Bytes)
	if err != nil {
		return nil, err
	}
	err = s.db.QueryRow(ctx, `SELECT count(*) FROM download_events WHERE `+scope,
		ownerID, projectID, from.AddDate(0, 0, -days), from).Scan(&a.PreviousDownloads)
	if err != nil {
		return nil, err
	}

	rows, _ := s.db.Query(ctx,
		`SELECT to_char(d, 'YYYY-MM-DD'), COALESCE(e.n, 0), COALESCE(e.b, 0)
		   FROM generate_series(date_trunc('day', $3::timestamptz AT TIME ZONE 'UTC'),
		                        date_trunc('day', $4::timestamptz AT TIME ZONE 'UTC'), '1 day') AS d
		   LEFT JOIN (
		     SELECT date_trunc('day', created_at AT TIME ZONE 'UTC') AS day, count(*) AS n, sum(bytes) AS b
		       FROM download_events WHERE `+scope+` GROUP BY 1
		   ) e ON e.day = d
		  ORDER BY d`, args...)
	if a.Daily, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DayPoint, error) {
		var p DayPoint
		return p, r.Scan(&p.Date, &p.Downloads, &p.Bytes)
	}); err != nil {
		return nil, err
	}

	// Column names come from this fixed list, never from the request.
	for col, dst := range map[string]*[]Count{
		"platform": &a.Platforms, "client": &a.Clients, "country": &a.Countries, "referrer": &a.Referrers,
	} {
		rows, _ := s.db.Query(ctx,
			`SELECT `+col+`, count(*) FROM download_events WHERE `+scope+`
			  GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10`, args...)
		if *dst, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Count, error) {
			var c Count
			return c, r.Scan(&c.Key, &c.Count)
		}); err != nil {
			return nil, err
		}
	}

	rows, _ = s.db.Query(ctx,
		`SELECT p.slug, p.name, count(e.id), COALESCE(sum(e.bytes), 0)
		   FROM projects p
		   LEFT JOIN download_events e ON e.project_id = p.id AND e.created_at >= $3 AND e.created_at < $4
		  WHERE p.owner_id = $1 AND ($2::uuid IS NULL OR p.id = $2)
		  GROUP BY p.id ORDER BY 3 DESC, p.name`, args...)
	if a.Projects, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (ProjectCount, error) {
		var p ProjectCount
		return p, r.Scan(&p.Slug, &p.Name, &p.Downloads, &p.Bytes)
	}); err != nil {
		return nil, err
	}

	rows, _ = s.db.Query(ctx,
		`SELECT p.name, r.version, r.created_at FROM releases r JOIN projects p ON p.id = r.project_id
		  WHERE p.owner_id = $1 AND ($2::uuid IS NULL OR p.id = $2) AND r.created_at >= $3 AND r.created_at < $4
		  ORDER BY r.created_at`, args...)
	if a.Releases, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Milestone, error) {
		var m Milestone
		return m, r.Scan(&m.Project, &m.Version, &m.CreatedAt)
	}); err != nil {
		return nil, err
	}
	return a, nil
}
