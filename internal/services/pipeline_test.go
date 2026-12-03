package services

import (
	"testing"

	"github.com/platinumpizza29/dropzone-server/internal/models"
)

func TestPlatformOf(t *testing.T) {
	for in, want := range map[string]string{
		"tool-x86_64-apple-darwin.tar.gz":      "macos",
		"Tool-1.2.0.dmg":                       "macos",
		"tool_1.2.0_macOS_arm64.zip":           "macos",
		"tool-x86_64-pc-windows-msvc.zip":      "windows",
		"tool-x86_64-pc-windows-gnu.zip":       "windows", // "gnu" must not win over "windows"
		"setup.exe":                            "windows",
		"tool_1.2.0_win_amd64.zip":             "windows",
		"tool-x86_64-unknown-linux-musl.tgz":   "linux",
		"tool_1.2.0_amd64.deb":                 "linux",
		"Tool-1.2.0.AppImage":                  "linux",
		"tool-1.2.0-x86_64-unknown-freebsd.gz": "bsd",
		"checksums.txt":                        "other",
		"winner-takes-all.tar.gz":              "other", // "win" inside a word is not Windows
	} {
		if got := PlatformOf(in); got != want {
			t.Errorf("PlatformOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientOf(t *testing.T) {
	for in, want := range map[string]string{
		"curl/8.4.0":  "curl",
		"Wget/1.21.4": "wget",
		"Homebrew/4.2.0 (Macintosh; arm64 Mac OS X 14.2) curl/8.4.0":           "homebrew",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15": "browser",
		"Mozilla/5.0 (compatible; Googlebot/2.1)":                              "bot",
		"Mozilla/5.0 (Windows NT; Windows NT 10.0) WindowsPowerShell/5.1":      "powershell",
		"Go-http-client/2.0":   "script",
		"python-requests/2.31": "script",
		"":                     "unknown",
		"SomethingCustom/1.0":  "other",
	} {
		if got := ClientOf(in); got != want {
			t.Errorf("ClientOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReferrerHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.GitHub.com/owner/repo?x=1":  "github.com",
		"https://news.ycombinator.com/item?id=1": "news.ycombinator.com",
		"":                                       "",
		"not a url":                              "",
	} {
		if got := ReferrerHost(in); got != want {
			t.Errorf("ReferrerHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGitHubRepo(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/Owner/Repo":      "Owner/Repo",
		"https://github.com/owner/repo.git":  "owner/repo",
		"https://github.com/owner/repo/":     "owner/repo",
		"https://www.github.com/owner/repo":  "", // only the canonical host
		"https://github.com/owner":           "",
		"https://github.com/owner/repo/tree": "",
		"https://gitlab.com/owner/repo":      "",
		"":                                   "",
	} {
		if got := GitHubRepo(in); got != want {
			t.Errorf("GitHubRepo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTagRules(t *testing.T) {
	if !ValidTagPattern("v*.*.*") || ValidTagPattern("") || ValidTagPattern("v[") {
		t.Fatal("ValidTagPattern accepted/rejected the wrong patterns")
	}
	pl := &models.Pipeline{TagPattern: "v*.*.*"}
	cases := []struct {
		tag        string
		prerelease bool
		include    bool
		skip       bool
	}{
		{"v1.2.3", false, false, false},
		{"1.2.3", false, false, true},     // pattern needs the v
		{"v1.2.3-rc1", true, false, true}, // pre-release, not included
		{"v1.2.3-rc1", true, true, false}, // pre-release, included
		{"nightly", false, false, true},
	}
	for _, c := range cases {
		pl.IncludePrereleases = c.include
		if got := TagSkipReason(pl, c.tag, c.prerelease) != ""; got != c.skip {
			t.Errorf("tag %q prerelease=%v include=%v: skip=%v, want %v", c.tag, c.prerelease, c.include, got, c.skip)
		}
	}
}
