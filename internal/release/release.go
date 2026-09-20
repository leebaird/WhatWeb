// Package release uploads verified build artifacts to a draft GitHub release.
package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var tagPattern = regexp.MustCompile(`^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$`)
var repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var shaPattern = regexp.MustCompile(`^[a-f0-9]{40}$`)

type Options struct{ Repository, Tag, Commit, Directory, Token string }

func Validate(o Options) error {
	if !repositoryPattern.MatchString(o.Repository) || !tagPattern.MatchString(o.Tag) || !shaPattern.MatchString(o.Commit) {
		return errors.New("repository, semantic version tag, and full commit SHA are required")
	}
	if o.Token == "" || o.Directory == "" {
		return errors.New("artifact directory and GitHub token are required")
	}
	return nil
}

// Artifacts verifies every GoReleaser checksum and adds the native installers.
// The exact inventory prevents uploading build intermediates or unrelated files.
func Artifacts(directory, tag string) ([]string, []byte, error) {
	if !tagPattern.MatchString(tag) {
		return nil, nil, errors.New("invalid release tag")
	}
	prefix := "whatweb_" + strings.TrimPrefix(tag, "v") + "_"
	var expected []string
	for _, arch := range []string{"amd64", "arm64"} {
		for _, suffix := range []string{"linux_" + arch + ".tar.gz", "linux_" + arch + ".deb", "linux_" + arch + ".rpm", "linux_" + arch + ".pkg.tar.zst", "darwin_" + arch + ".tar.gz", "darwin_" + arch + ".pkg"} {
			expected = append(expected, prefix+suffix)
		}
	}
	slices.Sort(expected)
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) != len(expected)+1 {
		return nil, nil, errors.New("unexpected release artifact count")
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || (entry.Name() != "checksums.txt" && !slices.Contains(expected, entry.Name())) {
			return nil, nil, errors.New("unexpected artifact or non-regular file")
		}
	}
	manifest, err := readManifest(filepath.Join(directory, "checksums.txt"))
	if err != nil {
		return nil, nil, err
	}
	if len(manifest) != 10 {
		return nil, nil, errors.New("expected ten GoReleaser checksums")
	}
	var checksums strings.Builder
	for _, name := range expected {
		digest, err := hashFile(filepath.Join(directory, name))
		if err != nil {
			return nil, nil, err
		}
		if !strings.HasSuffix(name, ".pkg") {
			if manifest[name] != digest {
				return nil, nil, fmt.Errorf("checksum mismatch for %s", name)
			}
			delete(manifest, name)
		}
		fmt.Fprintf(&checksums, "%s  %s\n", digest, name)
	}
	if len(manifest) != 0 {
		return nil, nil, errors.New("unexpected manifest entry")
	}
	return expected, []byte(checksums.String()), nil
}
func readManifest(path string) (map[string]string, error) {
	f, err := os.Open(path) // #nosec G304 -- explicit local CI artifact path.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	result := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(string(b)), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 || len(parts[0]) != 64 || result[parts[1]] != "" {
			return nil, errors.New("invalid checksum manifest")
		}
		if _, err := hex.DecodeString(parts[0]); err != nil {
			return nil, errors.New("invalid checksum digest")
		}
		result[parts[1]] = parts[0]
	}
	return result, nil
}
func hashFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- names are from the fixed artifact inventory.
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 256<<20 {
		return "", errors.New("invalid artifact size or type")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func Upload(ctx context.Context, o Options) error {
	if err := Validate(o); err != nil {
		return err
	}
	files, checksums, err := Artifacts(o.Directory, o.Tag)
	if err != nil {
		return err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	api := apiClient{client: client, token: o.Token, base: "https://api.github.com", uploads: "https://uploads.github.com"}
	return api.upload(ctx, o, files, checksums)
}

type apiClient struct {
	client               *http.Client
	token, base, uploads string
}

func (a apiClient) request(ctx context.Context, method, endpoint, contentType string, body io.Reader, result any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return errors.New("invalid GitHub request")
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if file, ok := body.(*os.File); ok {
		info, err := file.Stat()
		if err != nil {
			return err
		}
		req.ContentLength = info.Size()
	}
	res, err := a.client.Do(req)
	if err != nil {
		return errors.New("GitHub request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("GitHub returned HTTP %d", res.StatusCode)
	}
	if result == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		return err
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(result)
}
func (a apiClient) upload(ctx context.Context, o Options, files []string, checksums []byte) error {
	base := a.base + "/repos/" + o.Repository
	var commit struct {
		SHA string `json:"sha"`
	}
	if err := a.request(ctx, "GET", base+"/commits/"+url.PathEscape(o.Tag), "", nil, &commit); err != nil {
		return err
	}
	if commit.SHA != o.Commit {
		return errors.New("release tag no longer points to the workflow commit")
	}
	body, err := json.Marshal(map[string]any{"tag_name": o.Tag, "target_commitish": o.Commit, "name": o.Tag, "draft": true, "prerelease": strings.Contains(o.Tag, "-"), "body": "Go binaries and Linux packages with unsigned macOS installers. Verify checksums.txt before installation."})
	if err != nil {
		return err
	}
	var release struct {
		ID    int64 `json:"id"`
		Draft bool  `json:"draft"`
	}
	if err := a.request(ctx, "POST", base+"/releases", "application/json", bytes.NewReader(body), &release); err != nil {
		return err
	}
	if release.ID <= 0 || !release.Draft {
		return errors.New("GitHub did not create a draft release")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/releases/%d/assets?name=", a.uploads, o.Repository, release.ID)
	for _, name := range files {
		f, err := os.Open(filepath.Join(o.Directory, name)) // #nosec G304 -- validated same-workflow artifact inventory.
		if err != nil {
			return err
		}
		uploadErr := a.request(ctx, "POST", endpoint+url.QueryEscape(name), "application/octet-stream", f, nil)
		if err := errors.Join(uploadErr, f.Close()); err != nil {
			return fmt.Errorf("upload %s: %w", name, err)
		}
	}
	return a.request(ctx, "POST", endpoint+"checksums.txt", "text/plain", bytes.NewReader(checksums), nil)
}
