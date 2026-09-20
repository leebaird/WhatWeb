package scanner

import (
	"context"
	"encoding/base64"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sync"
	"testing"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/target"
)

func inputTargets(values ...string) iter.Seq2[target.Target, error] {
	return func(yield func(target.Target, error) bool) {
		for _, value := range values {
			u, err := url.Parse(value)
			if !yield(target.Target{URL: u}, err) {
				return
			}
		}
	}
}
func newScanner(t *testing.T, config Config) *Scanner {
	t.Helper()
	engine, err := detector.New([]catalog.Plugin{{Name: "Fixture", Matches: []map[string]any{{"text": "fixture"}}}})
	if err != nil {
		t.Fatal(err)
	}
	client, err := httpx.New(httpx.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	scan, err := New(config, client, engine)
	if err != nil {
		t.Fatal(err)
	}
	return scan
}
func TestRedirectCredentialsAndURLIdentity(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	var foreign http.Header
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		foreign = r.Header.Clone()
		mu.Unlock()
		_, _ = w.Write([]byte("fixture"))
	}))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/same", http.StatusFound)
			return
		}
		if r.URL.Path == "/same" {
			if r.Header.Get("Authorization") == "" {
				t.Error("same-origin authorization missing")
			}
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("fixture"))
	}))
	defer server.Close()
	config := DefaultConfig()
	config.Workers = 1
	config.Header = http.Header{"Authorization": {"Bearer secret"}, "X-API-Key": {"secret"}}
	scan := newScanner(t, config)
	count := 0
	err := scan.Scan(t.Context(), inputTargets(server.URL+"/start", server.URL+"/Path?q=1", server.URL+"/Path?q=2", server.URL+"/path?q=1", server.URL+"/Path?q=1"), func(Result) error { count++; return nil }, func(_, _ string, err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if foreign.Get("Authorization") != "" || foreign.Get("X-API-Key") != "" {
		t.Fatal("credentials crossed origins")
	}
	if count != 6 {
		t.Fatalf("reported %d responses; paths=%v", count, paths)
	}
}
func TestURLCredentialsAreNotReported(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("u:secret")) {
			t.Error("basic authorization missing")
		}
		_, _ = w.Write([]byte("fixture"))
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	u.User = url.UserPassword("u", "secret")
	scan := newScanner(t, DefaultConfig())
	if err := scan.Scan(t.Context(), inputTargets(u.String()), func(result Result) error {
		if result.Target != server.URL {
			t.Errorf("reported credential-bearing URL %q", result.Target)
		}
		return nil
	}, func(_, _ string, err error) { t.Error(err) }); err != nil {
		t.Fatal(err)
	}
}
func TestCancellationAndReportFailure(t *testing.T) {
	scan := newScanner(t, DefaultConfig())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := scan.Scan(ctx, inputTargets("http://example.test"), func(Result) error { return nil }, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("fixture")) }))
	defer server.Close()
	want := errors.New("report write failed")
	if err := scan.Scan(t.Context(), inputTargets(server.URL), func(Result) error { return want }, nil); !errors.Is(err, want) {
		t.Fatalf("got %v", err)
	}
}
func TestFilePacket(t *testing.T) {
	packet := []byte("HTTP/1.1 401 Unauthorized\r\nServer: Fixture\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nfixture")
	response, err := FileResponse(packet)
	if err != nil {
		t.Fatal(err)
	}
	if response.Status != 401 || response.Body != "fixture" || !reflect.DeepEqual(response.Headers, map[string]string{"server": "Fixture", "set-cookie": "a=1\nb=2"}) {
		t.Fatalf("%#v", response)
	}
}
