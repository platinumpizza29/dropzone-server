package utils

import "testing"

func TestSanitizeFilename(t *testing.T) {
	cases := map[string]string{
		"app-1.2.0.tar.gz":      "app-1.2.0.tar.gz",
		"../../etc/passwd":      "passwd",
		`C:\Users\me\setup.exe`: "setup.exe",
		"my file (final).zip":   "my_file_final_.zip",
		".hidden":               "hidden",
		"..":                    "",
		"/":                     "",
		"résumé.pdf":            "r_sum_.pdf",
	}
	for in, want := range cases {
		if got := SanitizeFilename(in); got != want {
			t.Errorf("SanitizeFilename(%q) = %q, want %q", in, got, want)
		}
		if got := SanitizeFilename(in); SanitizeFilename(got) != got {
			t.Errorf("SanitizeFilename not idempotent for %q", in)
		}
	}
}
