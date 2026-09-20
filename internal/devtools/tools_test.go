package devtools

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNiktoPathsStayOnSelectedOrigin(t *testing.T) {
	log := "+ Target Hostname: example.test\n+ Target Port: 443\n+ SSL Info: certificate\n+ Start Time: now\n+ /Admin?a=1: finding\n"
	got, err := NiktoTargets(log)
	if err != nil || len(got) != 1 || got[0] != "https://example.test:443/Admin?a=1" {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := NiktoTargets(log + "+ //other.test/x: finding\n"); err == nil {
		t.Fatal("cross-origin path accepted")
	}
}
func TestUpdatesAreValidatedAndIncludeAttribution(t *testing.T) {
	for _, kind := range []string{"domains", "country"} {
		t.Run(kind, func(t *testing.T) {
			var b bytes.Buffer
			if kind == "domains" {
				z := zip.NewWriter(&b)
				f, err := z.Create("top-1m.csv")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write([]byte("1,example.com\n2,example.org\n")); err != nil {
					t.Fatal(err)
				}
				if err := z.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				z := gzip.NewWriter(&b)
				if _, err := z.Write([]byte("192.0.2.0,192.0.2.255,GB\n")); err != nil {
					t.Fatal(err)
				}
				if err := z.Close(); err != nil {
					t.Fatal(err)
				}
			}
			dir := filepath.Join(t.TempDir(), "data")
			source, _ := url.Parse("https://example.test/data")
			if err := writeUpdate(kind, dir, b.Bytes(), source, "now", "provider attribution"); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(dir, "source.json")) // #nosec G304 -- test-owned temporary directory.
			if err != nil {
				t.Fatal(err)
			}
			var metadata map[string]string
			if err := json.Unmarshal(data, &metadata); err != nil {
				t.Fatal(err)
			}
			if metadata["attribution"] != "provider attribution" || len(metadata["download_sha256"]) != 64 {
				t.Fatalf("%s", data)
			}
			if err := writeUpdate(kind, dir, b.Bytes(), source, "", "changed"); err == nil {
				t.Fatal("existing output overwritten")
			}
		})
	}
	for _, input := range []string{"1,example.com/path\n", "1,example.com\n3,other.test\n", "1,a.test@other.test\n"} {
		if _, err := readDomains(strings.NewReader(input)); err == nil {
			t.Errorf("invalid ranking accepted: %s", input)
		}
	}
}
func TestPatternAndCommon(t *testing.T) {
	file := filepath.Join(t.TempDir(), "page.html")
	if err := os.WriteFile(file, []byte(`<title>Fixture</title><widget name="one">`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errout bytes.Buffer
	if code := Run(t.Context(), []string{"pattern", file}, &out, &errout); code != 0 {
		t.Fatalf("%d %s", code, &errout)
	}
	if !json.Valid(out.Bytes()) || !bytes.Contains(out.Bytes(), []byte("md5")) {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := common([]string{file, file}, 1, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"count":2`) {
		t.Fatal(out.String())
	}
}
