// Package httpx owns the HTTP transport used by scanner requests. Redirects are
// returned to the scanner so each response can be fingerprinted independently.
package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/leebaird/WhatWeb/internal/target"
)

const DefaultMaxBodyBytes int64 = 16 << 20

// ErrBodyLimit means the response was not fingerprinted because truncation can
// change both signature matches and content hashes.
var ErrBodyLimit = errors.New("response exceeds body limit")

type Config struct {
	OpenTimeout  time.Duration
	ReadTimeout  time.Duration
	MaxBodyBytes int64
	Insecure     bool
	NoCookies    bool
	Proxy        *url.URL
	Certificate  *tls.Certificate
	CookieFile   string
}

func DefaultConfig() Config {
	return Config{OpenTimeout: 15 * time.Second, ReadTimeout: 30 * time.Second, MaxBodyBytes: DefaultMaxBodyBytes}
}

type Client struct {
	client    *http.Client
	transport *http.Transport
	maxBody   int64
	jar       *persistentJar
	proxied   bool
}

// Response preserves fields used by the original plugin interface.
type Response struct {
	URL        *url.URL
	Status     int
	Header     http.Header
	Body       []byte
	IP         netip.Addr
	IPName     string
	RawHeaders string
}

type Request struct {
	URL    *url.URL
	Method string
	Header http.Header
	Form   url.Values
}

func New(config Config) (*Client, error) {
	if config.OpenTimeout <= 0 || config.ReadTimeout <= 0 || config.MaxBodyBytes <= 0 || config.MaxBodyBytes > 1<<30 {
		return nil, errors.New("timeouts and body limit must be positive; body limit must not exceed 1 GiB")
	}
	if config.OpenTimeout > time.Hour || config.ReadTimeout > time.Hour {
		return nil, errors.New("timeouts must not exceed one hour")
	}
	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: config.OpenTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:    config.OpenTimeout,
		ResponseHeaderTimeout:  config.ReadTimeout,
		IdleConnTimeout:        30 * time.Second,
		ExpectContinueTimeout:  time.Second,
		MaxIdleConns:           100,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        25,
		MaxResponseHeaderBytes: 1 << 20,
		// The scanner explicitly opts into skipping certificate verification;
		// this setting belongs to this client, never a global transport.
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: config.Insecure}, // #nosec G402 -- explicit --insecure option.
	}
	if config.Certificate != nil {
		transport.TLSClientConfig.Certificates = []tls.Certificate{*config.Certificate}
	}
	if config.Proxy != nil {
		if (config.Proxy.Scheme != "http" && config.Proxy.Scheme != "https") || config.Proxy.Hostname() == "" || (config.Proxy.Path != "" && config.Proxy.Path != "/") || config.Proxy.RawQuery != "" || config.Proxy.Fragment != "" {
			return nil, errors.New("proxy must be an HTTP or HTTPS URL")
		}
		proxy := *config.Proxy
		transport.Proxy = http.ProxyURL(&proxy)
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   config.OpenTimeout + config.ReadTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var persistent *persistentJar
	if !config.NoCookies {
		jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
		if err != nil {
			return nil, fmt.Errorf("create cookie jar: %w", err)
		}
		persistent = &persistentJar{jar: jar, entries: make(map[string]storedCookie), path: config.CookieFile}
		if err := persistent.load(); err != nil {
			return nil, err
		}
		client.Jar = persistent
	}
	return &Client{client: client, transport: transport, maxBody: config.MaxBodyBytes, jar: persistent, proxied: config.Proxy != nil}, nil
}

func (c *Client) Close() {
	c.transport.CloseIdleConnections()
}

func (c *Client) LegacyCookies() string {
	if c.jar == nil {
		return ""
	}
	return c.jar.legacy
}

func (c *Client) SaveCookies() error {
	if c.jar == nil {
		return nil
	}
	return c.jar.save()
}

// Fetch performs one request. It closes the response on every path, enforces a
// limit on decompressed bytes, and does not include credentials in errors.
func (c *Client) Fetch(ctx context.Context, request Request) (*Response, error) {
	if request.URL == nil {
		return nil, errors.New("missing request URL")
	}
	u, err := target.ParseURL(request.URL.String())
	if err != nil {
		return nil, err
	}
	method := request.Method
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodPost {
		return nil, errors.New("unsupported request method")
	}
	var body io.Reader
	if request.Form != nil {
		body = strings.NewReader(request.Form.Encode())
	}
	var peer netip.Addr
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if address, ok := info.Conn.RemoteAddr().(*net.TCPAddr); ok {
			peer = address.AddrPort().Addr().Unmap()
		}
	}}
	ctx = httptrace.WithClientTrace(ctx, trace)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, errors.New("invalid HTTP request")
	}
	req.Header = request.Header.Clone()
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if request.Form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if host := req.Header.Get("Host"); host != "" {
		req.Host = host
		req.Header.Del("Host")
	}
	res, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			// Preserve the underlying error for errors.Is/As without exposing
			// the request URL and its userinfo or query in routine diagnostics.
			err = urlErr.Err
		}
		return nil, fmt.Errorf("HTTP request failed: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, c.maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > c.maxBody {
		return nil, ErrBodyLimit
	}
	var headers strings.Builder
	fmt.Fprintf(&headers, "%s %s\r\n", res.Proto, res.Status)
	if err := res.Header.Write(&headers); err != nil {
		return nil, fmt.Errorf("serialize response headers: %w", err)
	}
	u.User = nil
	ipName := ""
	if c.proxied {
		ipName = u.Hostname()
		peer, _ = netip.ParseAddr(ipName)
	}
	raw := strings.ReplaceAll(headers.String(), "\r\n", "\n") + "\n"
	return &Response{URL: u, Status: res.StatusCode, Header: res.Header.Clone(), Body: data, IP: peer, IPName: ipName, RawHeaders: raw}, nil
}

// RedirectHeaders keeps caller-supplied credentials on the original origin.
// The cookie jar independently applies domain, path and Secure restrictions.
func RedirectHeaders(headers http.Header, from, to *url.URL) http.Header {
	if sameOrigin(from, to) {
		return headers.Clone()
	}
	// Custom headers may contain secrets under arbitrary names. On an origin
	// change only retain headers whose purpose is content negotiation.
	result := make(http.Header)
	for _, name := range []string{"User-Agent", "Accept", "Accept-Language", "Accept-Encoding"} {
		if values := headers.Values(name); len(values) > 0 {
			result[name] = append([]string(nil), values...)
		}
	}
	return result
}

func sameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil && a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

func port(u *url.URL) string {
	if value := u.Port(); value != "" {
		return value
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}
