// Package scanner coordinates bounded target workers, redirects, and detectors.
package scanner

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/target"
)

type Config struct {
	Workers        int
	Aggression     int
	FollowRedirect string
	MaxRedirects   int
	Wait           time.Duration
	Header         http.Header
	MaxFileBytes   int64
}

func DefaultConfig() Config {
	return Config{Workers: 25, Aggression: 1, FollowRedirect: "always", MaxRedirects: 10, MaxFileBytes: httpx.DefaultMaxBodyBytes}
}

type Result struct {
	Target   string
	Response fingerprint.Target
	IP       netip.Addr
	Matches  detector.Results
}
type Diagnostic func(target, plugin string, err error)
type Scanner struct {
	config Config
	client *httpx.Client
	engine *detector.Engine
}

func New(config Config, client *httpx.Client, engine *detector.Engine) (*Scanner, error) {
	if client == nil || engine == nil {
		return nil, errors.New("scanner requires an HTTP client and detectors")
	}
	if config.Workers < 1 || config.Workers > 1024 {
		return nil, errors.New("workers must be between 1 and 1024")
	}
	if config.Aggression != 1 && config.Aggression != 3 && config.Aggression != 4 {
		return nil, errors.New("aggression must be 1, 3, or 4")
	}
	switch config.FollowRedirect {
	case "always", "never", "http-only", "meta-only", "same-site":
	default:
		return nil, errors.New("invalid redirect mode")
	}
	if config.MaxRedirects < 0 || config.MaxRedirects > 1000 || config.Wait < 0 || config.Wait > time.Hour {
		return nil, errors.New("invalid redirect or wait limit")
	}
	if config.MaxFileBytes <= 0 || config.MaxFileBytes > 1<<30 {
		return nil, errors.New("invalid file size limit")
	}
	config.Header = config.Header.Clone()
	if config.Header == nil {
		config.Header = make(http.Header)
	}
	if config.Header.Get("Cookie") == "" && client.LegacyCookies() != "" {
		config.Header.Set("Cookie", client.LegacyCookies())
	}
	return &Scanner{config: config, client: client, engine: engine}, nil
}

// Scan bounds in-flight work and propagates cancellation through requests and
// callbacks. A failed target is reported through diagnostic; other targets run.
func (s *Scanner) Scan(ctx context.Context, inputs iter.Seq2[target.Target, error], report func(Result) error, diagnostic Diagnostic) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	queue := make(chan target.Target, s.config.Workers)
	var workers sync.WaitGroup
	var seen sync.Map
	var reportMu sync.Mutex
	emit := func(result Result) error { reportMu.Lock(); defer reportMu.Unlock(); return report(result) }
	log := func(name, plugin string, err error) {
		if diagnostic != nil {
			reportMu.Lock()
			defer reportMu.Unlock()
			diagnostic(name, plugin, err)
		}
	}
	claim := func(key string) bool { _, loaded := seen.LoadOrStore(key, struct{}{}); return !loaded }
	for range s.config.Workers {
		workers.Go(func() {
			for input := range queue {
				if ctx.Err() != nil {
					return
				}
				if !claim(input.String()) {
					continue
				}
				if err := s.scanTarget(ctx, input, claim, emit, log); err != nil {
					cancel(err)
					return
				}
			}
		})
	}
	for input, err := range inputs {
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			log("", "", err)
			continue
		}
		select {
		case queue <- input:
		case <-ctx.Done():
		}
	}
	close(queue)
	workers.Wait()
	return context.Cause(ctx)
}

func (s *Scanner) scanTarget(ctx context.Context, input target.Target, claim func(string) bool, report func(Result) error, diagnostic Diagnostic) error {
	current := input
	headers := s.config.Header.Clone()
	if current.URL != nil && current.URL.User != nil {
		if headers == nil {
			headers = make(http.Header)
		}
		if headers.Get("Authorization") == "" {
			password, _ := current.URL.User.Password()
			headers.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(current.URL.User.Username()+":"+password)))
		}
		clean := *current.URL
		clean.User = nil
		current.URL = &clean
	}
	for hop := 0; ; hop++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		response, ip, err := s.open(ctx, current, headers)
		if err != nil {
			diagnostic(current.String(), "", err)
			return nil
		}
		fetch := func(ctx context.Context, request httpx.Request) (*httpx.Response, error) {
			request.Header = httpx.RedirectHeaders(headers, current.URL, request.URL)
			result, err := s.client.Fetch(ctx, request)
			if err == nil {
				err = wait(ctx, s.config.Wait)
			}
			return result, err
		}
		var probe detector.FetchFunc = fetch
		if current.File != "" {
			probe = nil
		}
		matches, err := s.engine.Detect(ctx, response, ip, s.config.Aggression, probe, func(plugin string, err error) { diagnostic(current.String(), plugin, err) })
		if err != nil {
			return err
		}
		if err := report(Result{Target: current.String(), Response: response, IP: ip, Matches: matches}); err != nil {
			return err
		}
		if current.File != "" {
			return nil
		}
		next, err := Redirect(response, s.config.FollowRedirect)
		if err != nil {
			diagnostic(current.String(), "", err)
			return nil
		}
		if next == nil {
			return nil
		}
		if hop >= s.config.MaxRedirects {
			diagnostic(current.String(), "", errors.New("redirect limit exceeded"))
			return nil
		}
		if !claim(next.String()) {
			return nil
		}
		headers = httpx.RedirectHeaders(headers, current.URL, next)
		current = target.Target{URL: next}
	}
}
func wait(ctx context.Context, duration time.Duration) error {
	if duration == 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Scanner) open(ctx context.Context, input target.Target, headers http.Header) (fingerprint.Target, netip.Addr, error) {
	if input.File != "" {
		file, err := os.Open(input.File) // #nosec G304 -- user-selected scan input; never a remote response path.
		if err != nil {
			return fingerprint.Target{}, netip.Addr{}, fmt.Errorf("open target file: %w", err)
		}
		defer func() { _ = file.Close() }()
		info, err := file.Stat()
		if err != nil {
			return fingerprint.Target{}, netip.Addr{}, err
		}
		if !info.Mode().IsRegular() {
			return fingerprint.Target{}, netip.Addr{}, errors.New("target file must be regular")
		}
		body, err := io.ReadAll(io.LimitReader(file, s.config.MaxFileBytes+1))
		if err != nil {
			return fingerprint.Target{}, netip.Addr{}, err
		}
		if int64(len(body)) > s.config.MaxFileBytes {
			return fingerprint.Target{}, netip.Addr{}, httpx.ErrBodyLimit
		}
		response, err := FileResponse(body)
		if err == nil {
			err = wait(ctx, s.config.Wait)
		}
		return response, netip.Addr{}, err
	}
	response, err := s.client.Fetch(ctx, httpx.Request{URL: input.URL, Header: headers})
	if err != nil {
		return fingerprint.Target{}, netip.Addr{}, err
	}
	if err := wait(ctx, s.config.Wait); err != nil {
		return fingerprint.Target{}, netip.Addr{}, err
	}
	result := fingerprint.NewTarget(response.URL, response.Status, response.Header, response.Body, response.RawHeaders)
	result.IPName = response.IPName
	return result, response.IP, nil
}

func Redirect(response fingerprint.Target, mode string) (*url.URL, error) {
	if mode == "never" || response.URL == nil {
		return nil, nil
	}
	var location string
	if mode != "http-only" {
		pattern, err := fingerprint.CompilePattern(`<meta[\s]+http\-equiv[\s]*=[\s]*['"]?refresh['"]?[^>]+content[\s]*=[^>]*[0-9]+;[\s]*url=['"]?([^"'>]+)['"]?[^>]*>`, 1)
		if err != nil {
			return nil, err
		}
		matches := pattern.FindAll(response.Body, 1)
		if len(matches) > 0 {
			location = strings.TrimSpace(detector.DecodeEntities(*matches[0][1]))
		}
	}
	if mode != "meta-only" && response.Status >= 300 && response.Status < 400 && response.Headers["location"] != "" {
		location = response.Headers["location"]
	}
	if location == "" {
		return nil, nil
	}
	ref, err := url.Parse(location)
	if err != nil {
		return nil, errors.New("invalid redirect URL")
	}
	next, err := target.ParseURL(response.URL.ResolveReference(ref).String())
	if err != nil {
		return nil, fmt.Errorf("redirect: %w", err)
	}
	if next.User != nil {
		return nil, errors.New("redirect URLs must not contain credentials")
	}
	if mode == "same-site" && !strings.EqualFold(next.Hostname(), response.URL.Hostname()) {
		return nil, nil
	}
	if next.String() == response.URL.String() {
		return nil, nil
	}
	return next, nil
}
