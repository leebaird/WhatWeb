// Package fingerprint implements declarative WhatWeb signature matching.
package fingerprint

import (
	"crypto/md5" // #nosec G501 -- legacy content fingerprint, not cryptographic authentication.
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var extractionFields = []string{"regexp", "account", "version", "os", "module", "model", "string", "firmware", "filepath"}
var compilationFields = []string{"regexp", "version", "os", "string", "account", "model", "firmware", "module", "filepath"}

type Match map[string]any

type Target struct {
	URL         *url.URL
	Status      int
	Body        string
	Headers     map[string]string
	RawHeaders  string
	RawResponse string
	MD5         string
	TagPattern  string
	IPName      string
}

func NewTarget(u *url.URL, status int, header http.Header, body []byte, rawHeaders string) Target {
	if u != nil && u.Host != "" && u.Path == "" {
		copy := *u
		copy.Path = "/"
		u = &copy
	}
	text := strings.ToValidUTF8(string(body), "\ufffd")
	// The reference hashes the UTF-8-scrubbed body, not the original wire bytes.
	digest := md5.Sum([]byte(text)) // #nosec G401 -- matching historical MD5 fingerprints only.
	headers := make(map[string]string, len(header))
	for name, values := range header {
		separator := ", "
		if strings.EqualFold(name, "Set-Cookie") {
			separator = "\n"
		}
		headers[strings.ToLower(name)] = strings.ToValidUTF8(strings.Join(values, separator), "\ufffd")
	}
	return Target{URL: u, Status: status, Body: text, Headers: headers, RawHeaders: rawHeaders, RawResponse: rawHeaders + text, MD5: hex.EncodeToString(digest[:]), TagPattern: TagPattern(text)}
}

type Rule struct {
	fields  Match
	pattern *Pattern
	regexps map[string]bool
}

func CompileRule(fields map[string]any) (Rule, error) {
	rule := Rule{fields: maps.Clone(fields), regexps: make(map[string]bool)}
	if value, ok := fields["url"]; ok {
		location, err := resolveURL(value, 0)
		if err != nil {
			return Rule{}, fmt.Errorf("url: %w", err)
		}
		rule.fields["url"] = location
	}
	for _, field := range compilationFields {
		expression, ok := fields[field].(map[string]any)
		if !ok {
			continue
		}
		source, ok := expression["regexp"].(string)
		if !ok {
			return Rule{}, fmt.Errorf("%s: expected regexp declaration", field)
		}
		pattern, err := CompilePattern(source, integer(expression["options"]))
		if err != nil {
			return Rule{}, fmt.Errorf("%s: %w", field, err)
		}
		rule.pattern = pattern
		rule.regexps[field] = true
	}
	if text, ok := fields["text"].(string); ok {
		pattern, err := CompilePattern(regexp.QuoteMeta(text), 0)
		if err != nil {
			return Rule{}, err
		}
		rule.pattern = pattern
	}
	return rule, nil
}

func resolveURL(value any, depth int) (string, error) {
	if depth > 16 {
		return "", fmt.Errorf("probe URL expression exceeds nesting limit")
	}
	if text, ok := value.(string); ok {
		return text, nil
	}
	expression, ok := value.(map[string]any)
	if !ok || len(expression) != 1 {
		return "", fmt.Errorf("expected a string or probe URL expression")
	}
	if expression["random"] == "base36" {
		// Match the original 0...36**8 range while using secure randomness.
		value, err := rand.Int(rand.Reader, big.NewInt(2_821_109_907_456))
		if err != nil {
			return "", fmt.Errorf("generate probe name: %w", err)
		}
		return strconv.FormatInt(value.Int64(), 36), nil
	}
	if values, ok := expression["concat"].([]any); ok {
		var result strings.Builder
		for _, part := range values {
			text, err := resolveURL(part, depth+1)
			if err != nil {
				return "", err
			}
			result.WriteString(text)
		}
		return result.String(), nil
	}
	return "", fmt.Errorf("unknown probe URL expression")
}

func (r Rule) URL() string {
	value, _ := r.fields["url"].(string)
	return value
}

func (r Rule) Match(target Target) []Match {
	matches, _ := r.MatchChecked(target)
	return matches
}

func (r Rule) MatchChecked(target Target) ([]Match, error) {
	text, exists := searchContext(target, stringValue(r.fields["search"]))
	if !exists {
		return nil, nil
	}
	var matches []Match
	appendMatch := func(match Match) {
		match = maps.Clone(match)
		if match["certainty"] == nil {
			match["certainty"] = 100
		}
		matches = append(matches, match)
	}
	if query, ok := r.fields["ghdb"].(string); ok && matchGHDB(query, target) {
		appendMatch(r.fields)
	}
	if _, ok := r.fields["text"].(string); ok && r.pattern.Match(text) {
		appendMatch(r.fields)
	}
	if digest, ok := r.fields["md5"].(string); ok && target.MD5 == digest {
		appendMatch(r.fields)
	}
	if pattern, ok := r.fields["tagpattern"].(string); ok && target.TagPattern == pattern {
		appendMatch(r.fields)
	}
	if r.pattern != nil {
		captures := r.pattern.FindAll(text, 10_001)
		if len(captures) > 10_000 {
			return nil, fmt.Errorf("signature result limit exceeded")
		}
		if len(captures) > 0 {
			for _, field := range extractionFields {
				if !r.regexps[field] {
					continue
				}
				values := []string{}
				for _, capture := range captures {
					index := 0
					if len(capture) > 1 {
						offset := integer(r.fields["offset"])
						if offset < 0 {
							offset += len(capture) - 1
						}
						index = offset + 1
						if offset < 0 {
							continue
						}
					}
					if index < len(capture) && capture[index] != nil {
						values = append(values, *capture[index])
					}
				}
				slices.Sort(values)
				match := maps.Clone(r.fields)
				match[field] = slices.Compact(values)
				appendMatch(match)
			}
		}
	}
	if len(matches) == 0 {
		return nil, nil // URL/status alone do not match in the reference engine.
	}
	if status, exists := r.fields["status"]; exists && integer(status) != target.Status {
		return nil, nil
	}
	if location, ok := r.fields["url"].(string); ok && !matchURL(location, target.URL) {
		return nil, nil
	}
	// The reference appends the original rule again after a URL/status guard.
	// Preserve this for the verbose/object contracts, even though brief output
	// later deduplicates identical values.
	_, statusGuard := r.fields["status"]
	_, urlGuard := r.fields["url"]
	if statusGuard || urlGuard {
		appendMatch(r.fields)
	}
	return matches, nil
}

func searchContext(target Target, where string) (string, bool) {
	switch where {
	case "", "body":
		return target.Body, true
	case "all":
		return target.RawResponse, true
	case "headers":
		return target.RawHeaders, true
	case "uri.path":
		if target.URL != nil {
			return target.URL.EscapedPath(), true
		}
	case "uri.query":
		if target.URL != nil && (target.URL.RawQuery != "" || target.URL.ForceQuery) {
			return target.URL.RawQuery, true
		}
	case "uri.extension":
		if target.URL != nil {
			match := extensionPattern.FindStringSubmatch(target.URL.EscapedPath())
			if len(match) > 1 {
				return match[1], true
			}
		}
	default:
		if strings.HasPrefix(where, "headers[") && strings.HasSuffix(where, "]") {
			value, ok := target.Headers[strings.ToLower(where[8:len(where)-1])]
			return value, ok
		}
		return target.Body, true
	}
	return "", false
}

var extensionPattern = regexp.MustCompile(`\.(\w{3,6})$`)
var tagPattern = regexp.MustCompile(`<([^\s>]*)`)

func TagPattern(body string) string {
	var tags []string
	inScript := false
	for _, match := range tagPattern.FindAllStringSubmatch(body, -1) {
		tag := strings.ToLower(match[1])
		if !inScript || tag == "/script" {
			tags = append(tags, tag)
		}
		switch tag {
		case "script":
			inScript = true
		case "/script":
			inScript = false
		}
	}
	return strings.Join(tags, ",")
}

func matchURL(location string, u *url.URL) bool {
	if u == nil {
		return false
	}
	text := u.EscapedPath()
	if text == "" {
		text = "/"
	}
	if strings.Contains(location, "?") {
		if u.RawQuery == "" && !u.ForceQuery {
			return false
		}
		text += "?" + u.RawQuery
	}
	if strings.HasPrefix(location, "/") {
		return text == location
	}
	// Legacy relative URL guards are regular expressions, even though the
	// request URL itself is resolved as a literal reference.
	pattern, err := CompilePattern(location+"$", 0)
	return err == nil && pattern.Match(text)
}

func integer(value any) int {
	switch n := value.(type) {
	case int:
		return n
	case float64:
		return int(n)
	default:
		return 0
	}
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

var ghdbTitle = regexp.MustCompile(`(?i)intitle:(?:"([^"]*)"|([^"\s]+))`)
var ghdbFiletype = regexp.MustCompile(`(?i)filetype:(?:"([^"]*)"|([^"\s]+))`)
var ghdbURL = regexp.MustCompile(`(?i)inurl:(?:"([^"]*)"|([^"\s]+))`)
var ghdbWords = regexp.MustCompile(`([^ "]+)|("[^"]+")`)

func matchGHDB(query string, target Target) bool {
	checks := 0
	// Preserve the reference's unusual array-string conversion for intitle
	// and filetype; correcting it changes existing detections.
	for _, part := range []struct {
		pattern *regexp.Regexp
		kind    string
	}{{ghdbTitle, "title"}, {ghdbFiletype, "filetype"}, {ghdbURL, "url"}} {
		matches := part.pattern.FindAllStringSubmatch(query, -1)
		if len(matches) == 0 {
			continue
		}
		if part.kind == "url" {
			for _, match := range matches {
				checks++
				if target.URL == nil || !strings.Contains(strings.ToLower(target.URL.String()), strings.ToLower(match[1]+match[2])) {
					return false
				}
			}
		} else {
			checks++
			// Ruby Array#to_s is inspect, including brackets and quotes.
			var elements []string
			for _, match := range matches {
				elements = append(elements, fmt.Sprintf("[%q]", match[1]+match[2]))
			}
			value := "[" + strings.Join(elements, ", ") + "]"
			if part.kind == "title" {
				pattern := regexp.MustCompile(`(?i)<title>[^<]*` + regexp.QuoteMeta(value) + `[^<]*</title>`)
				if !pattern.MatchString(target.Body) {
					return false
				}
			} else if target.URL == nil || !strings.HasSuffix(strings.ToLower(target.URL.EscapedPath()), strings.ToLower(value)) {
				return false
			}
		}
		query = part.pattern.ReplaceAllString(query, "")
	}
	for _, word := range ghdbWords.FindAllString(query, -1) {
		word = strings.ReplaceAll(word, "\"", "")
		negative := strings.HasPrefix(word, "-")
		if negative || strings.HasPrefix(word, "+") {
			word = word[1:]
		}
		checks++
		found := strings.Contains(strings.ToLower(target.Body), strings.ToLower(word))
		if found == negative {
			return false
		}
	}
	return checks > 0
}
