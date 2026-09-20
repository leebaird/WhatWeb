package httpx

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCookiePersistenceRetainsScopeAndSecurity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies.json")
	config := DefaultConfig()
	config.CookieFile = path
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	origin, _ := url.Parse("https://example.test/private/login")
	client.jar.SetCookies(origin, []*http.Cookie{{Name: "token", Value: "secret", Path: "/private", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(time.Hour)}})
	if err := client.SaveCookies(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	loaded, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	for _, tt := range []struct {
		url   string
		count int
	}{{"https://example.test/private/next", 1}, {"http://example.test/private/next", 0}, {"https://example.test/public", 0}, {"https://other.test/private/next", 0}} {
		u, _ := url.Parse(tt.url)
		if got := len(loaded.jar.Cookies(u)); got != tt.count {
			t.Errorf("%s: %d cookies", tt.url, got)
		}
	}
}
func TestCookieStoreRejectsUnboundedAndInvalidData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies.json")
	if err := os.WriteFile(path, []byte(`{"schema":1,"cookies":[{"origin":"file:///etc/passwd","cookie":{"Name":"x","Value":"y"}}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	config := DefaultConfig()
	config.CookieFile = path
	if client, err := New(config); err == nil {
		client.Close()
		t.Fatal("accepted invalid cookie origin")
	}
}
func TestLegacyDomainlessCookiesAreExplicitHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cookies.txt")
	if err := os.WriteFile(path, []byte("token=secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config := DefaultConfig()
	config.CookieFile = path
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if client.LegacyCookies() != "token=secret;" {
		t.Fatal("legacy cookies not imported")
	}
	if err := client.SaveCookies(); err != nil {
		t.Fatal(err)
	}
	loaded, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	if loaded.LegacyCookies() != client.LegacyCookies() {
		t.Fatal("legacy cookies not retained")
	}
}
