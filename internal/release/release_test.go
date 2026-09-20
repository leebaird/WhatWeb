package release

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArtifactInventoryAndDigests(t *testing.T) {
	dir := t.TempDir()
	var manifest strings.Builder
	for _, arch := range []string{"amd64", "arm64"} {
		for _, suffix := range []string{"linux_" + arch + ".tar.gz", "linux_" + arch + ".deb", "linux_" + arch + ".rpm", "linux_" + arch + ".pkg.tar.zst", "darwin_" + arch + ".tar.gz", "darwin_" + arch + ".pkg"} {
			name := "whatweb_1.2.3_" + suffix
			b := []byte(name)
			if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(name, ".pkg") {
				fmt.Fprintf(&manifest, "%x  %s\n", sha256.Sum256(b), name)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(manifest.String()), 0600); err != nil {
		t.Fatal(err)
	}
	files, checksums, err := Artifacts(dir, "v1.2.3")
	if err != nil || len(files) != 12 || bytes.Count(checksums, []byte("\n")) != 12 {
		t.Fatalf("%d %s %v", len(files), checksums, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "whatweb_1.2.3_linux_amd64.deb"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Artifacts(dir, "v1.2.3"); err == nil {
		t.Fatal("tampered asset accepted")
	}
	if _, _, err := Artifacts(dir, "../escape"); err == nil {
		t.Fatal("unsafe tag accepted")
	}
}
func TestUploadRequiresExpectedCommitAndCreatesDraft(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprint(same), func(t *testing.T) {
			writes := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer secret" {
					t.Error("missing authentication")
				}
				switch r.URL.Path {
				case "/repos/owner/repo/commits/v1.2.3":
					sha := strings.Repeat("a", 40)
					if !same {
						sha = strings.Repeat("b", 40)
					}
					_, _ = fmt.Fprintf(w, `{"sha":%q}`, sha)
				case "/repos/owner/repo/releases":
					writes++
					var body bytes.Buffer
					if _, err := body.ReadFrom(r.Body); err != nil {
						t.Error(err)
					}
					if !strings.Contains(body.String(), `"draft":true`) {
						t.Error("not a draft")
					}
					_, _ = w.Write([]byte(`{"id":42,"draft":true}`))
				case "/repos/owner/repo/releases/42/assets":
					writes++
					if r.URL.Query().Get("name") != "checksums.txt" {
						t.Error("wrong asset")
					}
					w.WriteHeader(201)
				default:
					t.Errorf("unexpected route %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			api := apiClient{client: server.Client(), token: "secret", base: server.URL, uploads: server.URL}
			err := api.upload(t.Context(), Options{Repository: "owner/repo", Tag: "v1.2.3", Commit: strings.Repeat("a", 40)}, nil, []byte("checksum"))
			if same {
				if err != nil || writes != 2 {
					t.Fatalf("writes=%d err=%v", writes, err)
				}
			} else if err == nil || writes != 0 {
				t.Fatalf("mismatched tag wrote release: %v", err)
			}
		})
	}
}
