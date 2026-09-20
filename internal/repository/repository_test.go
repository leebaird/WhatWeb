package repository

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNoLegacyExecutableSources(t *testing.T) {
	err := filepath.WalkDir("../..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "bin" || entry.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".rb") || entry.Name() == "Gemfile" || entry.Name() == "Rakefile" {
			t.Errorf("legacy executable source remains: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
func TestWorkflowActionPins(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*.yml")
	if err != nil {
		t.Fatal(err)
	}
	uses := regexp.MustCompile(`(?m)^\s*(?:-\s*)?uses:\s*(\S+)`)
	for _, file := range files {
		data, err := os.ReadFile(file) // #nosec G304 -- fixed repository workflow glob.
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range uses.FindAllStringSubmatch(string(data), -1) {
			if !isPinnedWorkflowReference(match[1]) {
				t.Errorf("action reference in %s must use $/ or an external full commit SHA: %s", file, match[1])
			}
		}
	}
}

var externalActionPin = regexp.MustCompile(`^[A-Za-z0-9_./-]+@[a-f0-9]{40}$`)

func isPinnedWorkflowReference(reference string) bool {
	if path, self := strings.CutPrefix(reference, "$/"); self {
		// GitHub resolves $/ at the running commit and disallows an explicit ref.
		return path != "." && fs.ValidPath(path) && !strings.ContainsRune(path, '@')
	}
	return externalActionPin.MatchString(reference)
}

func TestWorkflowReferencePolicy(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for _, tt := range []struct {
		reference string
		pinned    bool
	}{
		{"$/.github/workflows/go-ci.yml", true},
		{"$/.github/actions/setup", true},
		{"actions/checkout@" + sha, true},
		{"owner/repo/.github/workflows/ci.yml@" + sha, true},
		{"./.github/workflows/go-ci.yml", false},
		{"./.github/actions/setup", false},
		{"actions/checkout@main", false},
		{"actions/checkout@v7", false},
		{"actions/checkout@aaaaaaa", false},
		{"$/.github/workflows/go-ci.yml@main", false},
		{"$/.github/workflows/go-ci.yml@" + sha, false},
		{"$/../outside", false},
		{"$/", false},
		{"$/.", false},
	} {
		t.Run(tt.reference, func(t *testing.T) {
			if got := isPinnedWorkflowReference(tt.reference); got != tt.pinned {
				t.Fatalf("isPinnedWorkflowReference(%q) = %v, want %v", tt.reference, got, tt.pinned)
			}
		})
	}
}
