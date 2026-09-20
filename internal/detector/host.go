package detector

import (
	"context"
	"crypto/md5" // #nosec G501 -- historical fingerprint compatibility only.
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/program"
	"github.com/leebaird/WhatWeb/internal/target"
)

const metaRefreshSource = `<meta[\s]+http\-equiv[\s]*=[\s]*['"]?refresh['"]?[^>]+content[\s]*=[^>]*[0-9]+;[\s]*url=['"]?([^"'>]+)['"]?[^>]*>`

var metaRefresh, _ = fingerprint.CompilePattern(metaRefreshSource, 1)
var entities = regexp.MustCompile(`&(?:amp|lt|gt|quot|apos|#[0-9]+|#[xX][0-9a-fA-F]+);`)

type host struct {
	target     fingerprint.Target
	ip         netip.Addr
	fetch      FetchFunc
	diagnostic Diagnostic
	plugin     string
	requests   int
}

type pendingTarget struct {
	location string
	options  *program.Value
	response *httpx.Response
}

func (h *host) Call(ctx context.Context, receiver *program.Value, name string, args []*program.Value) (*program.Value, error) {
	if receiver == nil {
		return nil, fmt.Errorf("cannot call %s on an absent value", name)
	}
	switch receiver.Kind {
	case "uri":
		u, ok := receiver.Native.(*url.URL)
		if !ok {
			return nil, errors.New("invalid URI receiver")
		}
		if len(args) != 0 {
			return nil, errors.New("unexpected URI arguments")
		}
		switch name {
		case "path":
			return program.Text(u.EscapedPath()), nil
		case "host":
			hostname := u.Hostname()
			if hostname == "" {
				return nil, nil
			}
			if strings.Contains(hostname, ":") {
				hostname = "[" + hostname + "]"
			}
			return program.Text(hostname), nil
		case "query":
			if u.RawQuery == "" {
				return nil, nil
			}
			return program.Text(u.RawQuery), nil
		}
	case "target":
		t, ok := receiver.Native.(*pendingTarget)
		if !ok {
			return nil, errors.New("invalid target receiver")
		}
		switch name {
		case "http_options=":
			if len(args) != 1 || args[0] == nil || args[0].Kind != "object" {
				return nil, errors.New("invalid target HTTP options")
			}
			t.options = args[0]
			return args[0], nil
		case "open":
			method := "GET"
			var form url.Values
			if t.options != nil {
				if m := t.options.Fields["method"]; m != nil {
					method = m.String()
				}
				if data := t.options.Fields["data"]; data != nil && data.Kind == "object" {
					form = make(url.Values)
					for key, value := range data.Fields {
						form.Set(key, value.String())
					}
				}
			}
			response, err := h.request(ctx, t.location, method, form)
			if err != nil {
				return nil, err
			}
			t.response = response
			return receiver, nil
		case "body":
			if t.response == nil {
				return nil, nil
			}
			return program.Text(strings.ToValidUTF8(string(t.response.Body), "\ufffd")), nil
		}
	case "versions":
		if name == "matches_format" && len(args) == 0 {
			return program.Array(receiver.Items...), nil
		}
	case "constant":
		switch receiver.Text + "." + name {
		case "Global.open_target":
			if len(args) != 1 {
				return nil, errors.New("open_target expects a URL")
			}
			response, err := h.request(ctx, args[0].String(), "GET", nil)
			if err != nil {
				if h.diagnostic != nil {
					h.diagnostic(h.plugin, err)
				}
				return program.Array(nil, nil, nil, nil, program.Object(), nil), nil
			}
			t := fingerprint.NewTarget(response.URL, response.Status, response.Header, response.Body, response.RawHeaders)
			var ip *program.Value
			if response.IP.IsValid() {
				ip = program.Text(response.IP.String())
			}
			if response.IPName != "" {
				ip = program.Text(response.IPName)
			}
			return program.Array(program.Number(float64(t.Status)), uriValue(t.URL), ip, program.Text(t.Body), headerValue(t.Headers), program.Text(t.RawHeaders)), nil
		case "Global.decode_html_entities":
			if len(args) != 1 {
				return nil, errors.New("decode_html_entities expects one value")
			}
			if args[0] == nil {
				return nil, nil
			}
			return program.Text(DecodeEntities(args[0].String())), nil
		case "Global.rand", "Global.randstr":
			limit := int64(2_821_109_907_456)
			if name == "rand" {
				if len(args) != 1 || args[0] == nil || args[0].Kind != "number" || args[0].Number <= 0 || args[0].Number > math.MaxInt64 {
					return nil, errors.New("invalid random bound")
				}
				limit = int64(args[0].Number)
			}
			value, err := rand.Int(rand.Reader, big.NewInt(limit))
			if err != nil {
				return nil, err
			}
			if name == "randstr" {
				return program.Text(strconv.FormatInt(value.Int64(), 36)), nil
			}
			return program.Number(float64(value.Int64())), nil
		case "URI.join":
			if len(args) < 2 {
				return nil, errors.New("URI.join expects a base and reference")
			}
			u, err := url.Parse(args[0].String())
			if err != nil {
				return nil, errors.New("invalid base URI")
			}
			for _, arg := range args[1:] {
				ref, err := url.Parse(arg.String())
				if err != nil {
					return nil, errors.New("invalid reference URI")
				}
				u = u.ResolveReference(ref)
			}
			return uriValue(u), nil
		case "Regexp.escape":
			if len(args) != 1 {
				return nil, errors.New("pattern escaping expects a string")
			}
			return program.Text(regexp.QuoteMeta(args[0].String())), nil
		case "Regexp.new":
			if len(args) != 1 || len(args[0].String()) > 64<<10 {
				return nil, errors.New("invalid detector pattern")
			}
			pattern, err := fingerprint.CompilePattern(args[0].String(), 0)
			if err != nil {
				return nil, err
			}
			return &program.Value{Kind: "regex", Regex: pattern}, nil
		case "Digest::MD5.hexdigest":
			if len(args) != 1 || args[0] == nil {
				return nil, errors.New("MD5 fingerprint expects a string")
			}
			sum := md5.Sum([]byte(args[0].String())) // #nosec G401 -- content identification, never authentication.
			return program.Text(hex.EncodeToString(sum[:])), nil
		case "Base64.decode64":
			if len(args) != 1 {
				return nil, errors.New("Base64.decode64 expects a string")
			}
			// Legacy decode64 ignores non-alphabet bytes and missing padding.
			input := strings.Map(func(c rune) rune {
				if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
					return c
				}
				return -1
			}, strings.SplitN(args[0].String(), "=", 2)[0])
			data, _ := base64.RawStdEncoding.DecodeString(input)
			return program.Text(strings.ToValidUTF8(string(data), "\ufffd")), nil
		case "Target.new":
			if len(args) != 1 {
				return nil, errors.New("target constructor expects a URL")
			}
			return &program.Value{Kind: "target", Native: &pendingTarget{location: args[0].String()}}, nil
		case "Target.meta_refresh_regex":
			return &program.Value{Kind: "regex", Regex: metaRefresh}, nil
		case "Version.new":
			return h.versionMatches(ctx, args)
		}
	}
	return nil, fmt.Errorf("unsupported detector call %s.%s", receiver.Kind, name)
}

func (h *host) request(ctx context.Context, location, method string, form url.Values) (*httpx.Response, error) {
	if h.fetch == nil {
		return nil, errors.New("network requests are unavailable for this target")
	}
	if h.requests >= 10_000 {
		return nil, errors.New("detector request limit exceeded")
	}
	h.requests++
	ref, err := url.Parse(location)
	if err != nil {
		return nil, errors.New("invalid detector URL")
	}
	if !ref.IsAbs() {
		if h.target.URL == nil {
			return nil, errors.New("relative detector URL has no base")
		}
		ref = h.target.URL.ResolveReference(ref)
	}
	u, err := target.ParseURL(ref.String())
	if err != nil {
		return nil, err
	}
	return h.fetch(ctx, httpx.Request{URL: u, Method: method, Form: form})
}

func (h *host) versionMatches(ctx context.Context, args []*program.Value) (*program.Value, error) {
	if len(args) != 3 || args[1] == nil || args[1].Kind != "object" || args[2] == nil {
		return nil, errors.New("invalid version fingerprint table")
	}
	base, err := url.Parse(args[2].String())
	if err != nil {
		return nil, errors.New("invalid version base URL")
	}
	hashes := make(map[string]string)
	for _, version := range args[1].Keys {
		files := args[1].Fields[version]
		if files == nil || files.Kind != "array" {
			return nil, errors.New("invalid version file list")
		}
		for _, file := range files.Items {
			if file == nil || file.Kind != "array" || len(file.Items) != 2 {
				return nil, errors.New("invalid version file entry")
			}
			path := file.Items[0].String()
			if _, exists := hashes[path]; exists {
				continue
			}
			ref, err := url.Parse(path)
			if err != nil {
				return nil, errors.New("invalid fingerprint file URL")
			}
			response, err := h.request(ctx, base.ResolveReference(ref).String(), "GET", nil)
			if err != nil {
				return nil, err
			}
			sum := md5.Sum([]byte(strings.ToValidUTF8(string(response.Body), "\ufffd"))) // #nosec G401 -- historical content fingerprint.
			hashes[path] = hex.EncodeToString(sum[:])
		}
	}
	best := 0
	var versions []string
	for _, version := range args[1].Keys {
		count := 0
		for _, file := range args[1].Fields[version].Items {
			if hashes[file.Items[0].String()] == file.Items[1].String() {
				count++
			}
		}
		if count > best {
			best = count
			versions = nil
		}
		if count > 0 && count == best {
			versions = append(versions, version)
		}
	}
	slices.Sort(versions)
	result := &program.Value{Kind: "versions"}
	for _, version := range versions {
		result.Items = append(result.Items, program.Text(version))
	}
	return result, nil
}

// DecodeEntities retains CGI's five named entities and numeric entity handling.
func DecodeEntities(text string) string {
	return entities.ReplaceAllStringFunc(text, func(entity string) string {
		switch entity {
		case "&amp;":
			return "&"
		case "&lt;":
			return "<"
		case "&gt;":
			return ">"
		case "&quot;":
			return `"`
		case "&apos;":
			return "'"
		}
		digits := entity[2 : len(entity)-1]
		base := 10
		if strings.HasPrefix(digits, "x") || strings.HasPrefix(digits, "X") {
			base = 16
			digits = digits[1:]
		}
		n, err := strconv.ParseInt(digits, base, 32)
		if err != nil || !utf8.ValidRune(rune(n)) {
			return entity
		}
		return string(rune(n))
	})
}
