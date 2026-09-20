package httpx

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func newClient(t *testing.T, config Config) *Client {
	t.Helper()
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func parseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestTLSVerificationIsDefaultAndOptOutIsIsolated(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "test")
	}))
	t.Cleanup(server.Close)
	request := Request{URL: parseURL(t, server.URL)}
	verified := newClient(t, DefaultConfig())
	if _, err := verified.Fetch(t.Context(), request); err == nil {
		t.Fatal("accepted an untrusted certificate")
	}
	config := DefaultConfig()
	config.Insecure = true
	unverified := newClient(t, config)
	if _, err := unverified.Fetch(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if _, err := verified.Fetch(t.Context(), request); err == nil {
		t.Fatal("insecure client changed the verified client's behaviour")
	}
}

func TestRedirectResponseAndCookieScope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.URL.Path == "/start" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "value", Path: "/allowed", HttpOnly: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- fixture tests cookies received over plain HTTP.
			http.Redirect(w, r, "/allowed", http.StatusFound)
			return
		}
		if r.Header.Get("Cookie") == "session=value" {
			_, _ = io.WriteString(w, "cookie-present")
		}
	}))
	t.Cleanup(server.Close)
	client := newClient(t, DefaultConfig())
	result, err := client.Fetch(t.Context(), Request{URL: parseURL(t, server.URL+"/start")})
	if err != nil || result.Status != http.StatusFound {
		t.Fatalf("redirect response lost: %v, %v", result, err)
	}
	for _, path := range []string{"/allowed", "/other"} {
		result, err = client.Fetch(t.Context(), Request{URL: parseURL(t, server.URL+path)})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(result.Body), "cookie-present") != (path == "/allowed") {
			t.Fatalf("incorrect cookie scope for %s: %q", path, result.Body)
		}
	}
}

func TestDecompressedBodyLimit(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(bytes.Repeat([]byte("x"), 2048)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	}))
	t.Cleanup(server.Close)
	config := DefaultConfig()
	config.MaxBodyBytes = 1024
	_, err := newClient(t, config).Fetch(t.Context(), Request{URL: parseURL(t, server.URL)})
	if !errors.Is(err, ErrBodyLimit) {
		t.Fatalf("got %v, want ErrBodyLimit", err)
	}
}

func TestCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	config := DefaultConfig()
	config.ReadTimeout = 20 * time.Millisecond
	_, err := newClient(t, config).Fetch(t.Context(), Request{URL: parseURL(t, server.URL)})
	if err == nil {
		t.Fatal("request did not time out")
	}
}

func TestRedirectHeaders(t *testing.T) {
	headers := http.Header{"Authorization": {"secret"}, "Cookie": {"session=value"}, "X-Api-Key": {"secret"}, "User-Agent": {"test"}}
	from := parseURL(t, "https://example.com/path")
	for _, dest := range []string{"https://other.example/", "https://example.com:444/", "http://example.com/"} {
		got := RedirectHeaders(headers, from, parseURL(t, dest))
		if len(got) != 1 || got.Get("User-Agent") != "test" {
			t.Fatalf("credentials crossed origin boundary: %v", got)
		}
	}
	got := RedirectHeaders(headers, from, parseURL(t, "https://example.com:443/other"))
	if got.Get("Authorization") != "secret" {
		t.Fatal("same-origin credentials lost")
	}
	got.Set("Authorization", "changed")
	if headers.Get("Authorization") != "secret" {
		t.Fatal("mutated caller headers")
	}
}

func TestPublicSuffixCookiesRejected(t *testing.T) {
	client := newClient(t, DefaultConfig())
	client.client.Jar.SetCookies(parseURL(t, "https://foo.co.uk"), []*http.Cookie{{Name: "secret", Value: "value", Domain: "co.uk", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}})
	if cookies := client.client.Jar.Cookies(parseURL(t, "https://bar.co.uk")); len(cookies) != 0 {
		t.Fatal("public suffix cookie accepted")
	}
}

func TestProxyDoesNotBecomeTargetIP(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "unresolved.example.test" {
			t.Errorf("target=%s", r.URL)
		}
		if r.Header.Get("Proxy-Authorization") == "" {
			t.Error("missing proxy authentication")
		}
		w.WriteHeader(200)
	}))
	defer proxy.Close()
	config := DefaultConfig()
	config.Proxy, _ = url.Parse(proxy.URL)
	config.Proxy.User = url.UserPassword("user", "secret")
	client, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	u, _ := url.Parse("http://unresolved.example.test/")
	response, err := client.Fetch(t.Context(), Request{URL: u})
	if err != nil {
		t.Fatal(err)
	}
	if response.IP.IsValid() || response.IPName != "unresolved.example.test" {
		t.Fatalf("IP=%s IPName=%s", response.IP, response.IPName)
	}
	if strings.Contains(response.RawHeaders, "\r") || !strings.HasSuffix(response.RawHeaders, "\n\n") {
		t.Fatal("header normalization failed")
	}
}
