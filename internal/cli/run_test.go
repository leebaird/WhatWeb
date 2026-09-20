package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOptionsAndInformation(t *testing.T) {
	opts, targets, err := parse([]string{"example.test", "-a3", "-vv", "-t", "2", "--insecure", "--plugins=-Title"}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if opts.scan.Aggression != 3 || opts.verbosity != 2 || opts.scan.Workers != 2 || !opts.http.Insecure || len(targets) != 1 {
		t.Fatalf("%#v %v", opts, targets)
	}
	for _, args := range [][]string{{"--version"}, {"--help"}, {"--info-plugins=Title"}, {"--plugins=Title", "--list-plugins"}} {
		var out, errs bytes.Buffer
		if code := Run(t.Context(), args, strings.NewReader(""), &out, &errs, "9.8.7"); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errs.String())
		}
		if out.Len() == 0 {
			t.Fatalf("%v produced no output", args)
		}
	}
}
func TestSavedResponseJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "response.http")
	if err := os.WriteFile(path, []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.2\r\n\r\n<title>Hello &amp; world</title>"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := Run(t.Context(), []string{path, "-p", "Title,HTTPServer", "--quiet", "--log-json=-"}, strings.NewReader(""), &out, &errs, "test")
	if code != 0 || errs.Len() > 0 {
		t.Fatalf("code %d: %s", code, errs.String())
	}
	var records []map[string]any
	if err := json.Unmarshal(out.Bytes(), &records); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if len(records) != 1 {
		t.Fatal(records)
	}
	plugins := records[0]["plugins"].(map[string]any)
	if _, ok := plugins["Title"]; !ok {
		t.Fatal(plugins)
	}
}
func TestHTTPCLIAndGrep(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic dTpw" {
			t.Error("authorization not sent")
		}
		w.Header().Set("Server", "nginx/1.2")
		_, _ = w.Write([]byte("<title>Fixture</title>"))
	}))
	defer server.Close()
	var out, errs bytes.Buffer
	code := Run(t.Context(), []string{"-p", "Title,HTTPServer", server.URL, "-u", "u:p", "--grep=Fixture", "--quiet", "--log-json=-"}, strings.NewReader(""), &out, &errs, "test")
	if code != 0 || errs.Len() > 0 {
		t.Fatalf("code %d: %s", code, errs.String())
	}
	if strings.Contains(out.String(), "dTpw") || strings.Contains(out.String(), "u:p") {
		t.Fatal("credentials in report")
	}
	if !strings.Contains(out.String(), "Grep") {
		t.Fatal(out.String())
	}
}
func TestCustomPluginsAreDataOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsafe.json")
	if err := os.WriteFile(path, []byte(`{"name":"Unsafe","programs":{"passive":{"op":"call","text":"exec"}},"matches":[{"text":"x"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := Run(t.Context(), []string{"-p", path, "http://example.test"}, strings.NewReader(""), &out, &errs, "test")
	if code == 0 || !strings.Contains(errs.String(), "executable hooks are not accepted") {
		t.Fatalf("%d: %s", code, errs.String())
	}
}
