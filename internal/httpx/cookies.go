package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type storedCookie struct {
	Origin string      `json:"origin"`
	Cookie http.Cookie `json:"cookie"`
}
type persistentJar struct {
	jar     *cookiejar.Jar
	mu      sync.Mutex
	entries map[string]storedCookie
	path    string
	legacy  string
}

func (j *persistentJar) Cookies(u *url.URL) []*http.Cookie { return j.jar.Cookies(u) }
func (j *persistentJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.jar.SetCookies(u, cookies)
	if j.path == "" {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for _, cookie := range cookies {
		copy := *cookie // #nosec G124 -- scanning preserves server cookie attributes; this does not issue application sessions.
		domain := copy.Domain
		if domain == "" {
			domain = u.Hostname()
		}
		path := copy.Path
		if path == "" || path[0] != '/' {
			path = u.Path
			if i := strings.LastIndex(path, "/"); i > 0 {
				path = path[:i]
			} else {
				path = "/"
			}
		}
		key := domain + "\x00" + path + "\x00" + copy.Name
		if copy.MaxAge < 0 || (!copy.Expires.IsZero() && copy.Expires.Before(now)) {
			delete(j.entries, key)
			continue
		}
		if copy.MaxAge > 0 {
			copy.Expires = now.Add(time.Duration(min(copy.MaxAge, 10*365*24*3600)) * time.Second)
			copy.MaxAge = 0
		}
		copy.Path = path
		origin := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: path}
		if len(j.entries) >= 10_000 {
			if _, exists := j.entries[key]; !exists {
				continue
			}
		}
		j.entries[key] = storedCookie{Origin: origin.String(), Cookie: copy}
	}
}
func (j *persistentJar) load() error {
	if j.path == "" {
		return nil
	}
	file, err := os.Open(j.path) // #nosec G304 -- user-selected cookie store.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open cookie store: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 4<<20+1))
	if err != nil {
		return err
	}
	if len(data) > 4<<20 {
		return errors.New("cookie store exceeds 4 MiB")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil
	}
	if data[0] == '{' {
		var document struct {
			Schema  int            `json:"schema"`
			Cookies []storedCookie `json:"cookies"`
			Legacy  string         `json:"legacy,omitempty"`
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&document); err != nil {
			return errors.New("invalid cookie store JSON")
		}
		if document.Schema != 1 || len(document.Cookies) > 10000 {
			return errors.New("unsupported cookie store")
		}
		j.legacy = document.Legacy
		if strings.ContainsAny(j.legacy, "\r\n\x00") {
			return errors.New("invalid legacy cookie value")
		}
		for _, entry := range document.Cookies {
			origin, err := url.Parse(entry.Origin)
			if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Hostname() == "" || origin.User != nil {
				return errors.New("invalid cookie origin")
			}
			j.SetCookies(origin, []*http.Cookie{&entry.Cookie})
		}
		return nil
	}
	// Import the legacy domain-aware format as host-only cookies. It did not
	// record expiry, Secure, or path metadata; the new format retains all three.
	var domain string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(line, "# Domain:"); ok {
			domain = strings.TrimSpace(after)
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if domain == "" {
			if j.legacy != "" {
				j.legacy += " "
			}
			j.legacy += strings.TrimRight(line, ";") + ";"
			continue
		}
		origin, err := url.Parse("https://" + domain + "/")
		if err != nil || origin.Hostname() == "" || origin.User != nil {
			return errors.New("invalid legacy cookie domain")
		}
		request := &http.Request{Header: http.Header{"Cookie": {line}}}
		j.SetCookies(origin, request.Cookies())
	}
	return nil
}
func (j *persistentJar) save() error {
	if j.path == "" {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	document := struct {
		Schema  int            `json:"schema"`
		Cookies []storedCookie `json:"cookies"`
		Legacy  string         `json:"legacy,omitempty"`
	}{Schema: 1, Cookies: []storedCookie{}, Legacy: j.legacy}
	for _, key := range slices.Sorted(maps.Keys(j.entries)) {
		entry := j.entries[key]
		if entry.Cookie.Expires.IsZero() || entry.Cookie.Expires.After(time.Now()) {
			document.Cookies = append(document.Cookies, entry)
		}
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(j.path), ".whatweb-cookies-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := file.Write(append(data, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	// Rename replaces a symlink itself, never the file it points to.
	return os.Rename(name, j.path)
}
