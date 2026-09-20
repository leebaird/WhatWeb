// Package migration reads the legacy plugin declarations without executing
// source code. It is a development tool, not part of the scanner runtime.
package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/program"
)

type Catalog = catalog.Catalog
type Plugin = catalog.Plugin

var declaration = regexp.MustCompile(`(?m)^[\t ]*(name|authors|version|description|website|dorks|matches)[\t ]+`)
var hooks = regexp.MustCompile(`(?m)^[\t ]*(?:(passive|aggressive)[\t ]+do\b|def[\t ]+(startup|shutdown)\b)`)
var blockComments = regexp.MustCompile(`(?ms)^=begin\b.*?^=end[^\n]*`)

// Import returns a deterministic inventory, including an explicit pending entry
// for every declaration that cannot yet be converted. Callers must treat pending
// declarations and hooks as incomplete porting work.
func Import(root fs.FS) (Catalog, error) {
	result := Catalog{Schema: 1, Plugins: []Plugin{}}
	var names []string
	for _, directory := range []string{"plugins", "plugins-disabled", "my-plugins"} {
		files, err := fs.Glob(root, directory+"/*.rb")
		if err != nil {
			return Catalog{}, fmt.Errorf("inventory %s: %w", directory, err)
		}
		names = append(names, files...)
	}
	slices.Sort(names)
	if len(names) == 0 {
		return Catalog{}, fmt.Errorf("no legacy plugins found")
	}
	for _, name := range names {
		data, err := fs.ReadFile(root, name)
		if err != nil {
			return Catalog{}, fmt.Errorf("read %s: %w", name, err)
		}
		plugin, err := Parse(name, string(data))
		if err != nil {
			return Catalog{}, err
		}
		result.Plugins = append(result.Plugins, plugin)
	}
	return result, nil
}

func Parse(name, source string) (Plugin, error) {
	if !utf8.ValidString(source) {
		return Plugin{}, fmt.Errorf("%s: source is not UTF-8", name)
	}
	digest := sha256.Sum256([]byte(source))
	result := Plugin{Source: path.Clean(name), SHA256: hex.EncodeToString(digest[:]), Matches: []map[string]any{}, Hooks: []string{}, Pending: []string{}}
	firstHook := len(source)
	if location := hooks.FindStringIndex(source); location != nil {
		firstHook = location[0]
	}
	consumed := 0
	comments := blockComments.FindAllStringIndex(source, -1)
	for _, location := range declaration.FindAllStringSubmatchIndex(source, -1) {
		if location[0] < consumed || location[0] >= firstHook {
			continue
		}
		if slices.ContainsFunc(comments, func(bounds []int) bool { return bounds[0] <= location[0] && location[0] < bounds[1] }) {
			continue
		}
		key := source[location[2]:location[3]]
		parser := literalParser{source: source, pos: location[1]}
		value, err := parser.value()
		if err != nil {
			result.Pending = append(result.Pending, fmt.Sprintf("%s: %v", key, err))
			continue
		}
		consumed = parser.pos
		if err := setDeclaration(&result, key, value); err != nil {
			result.Pending = append(result.Pending, err.Error())
		}
	}
	for _, match := range hooks.FindAllStringSubmatch(source, -1) {
		result.Hooks = append(result.Hooks, match[1]+match[2])
	}
	result.Programs = make(map[string]*program.Node)
	result.Corrections = corrections(result.Name)
	if result.Name == "Sophos-Email-Appliance" {
		result.Native = "sophos-redirect"
		filtered := result.Matches[:0]
		for _, rule := range result.Matches {
			if rule["search"] != "headers" {
				filtered = append(filtered, rule)
			}
		}
		result.Matches = filtered
	}
	if result.Name == "Country" || result.Name == "Charset" {
		result.Native = strings.ToLower(result.Name)
		return result, nil
	}
	for _, location := range hooks.FindAllStringSubmatchIndex(source, -1) {
		var kind string
		if location[2] >= 0 {
			kind = source[location[2]:location[3]]
		} else {
			kind = source[location[4]:location[5]]
		}
		code, err := CompileHook(source, location[1])
		if err == nil {
			code = repairHook(result.Name, code)
			err = program.Prepare(code)
		}
		if err != nil {
			result.HookPending = append(result.HookPending, kind+": "+err.Error())
		} else {
			result.Programs[kind] = code
		}
	}
	if result.Name == "" {
		return Plugin{}, fmt.Errorf("%s: no literal plugin name", name)
	}
	return result, nil
}

func setDeclaration(plugin *Plugin, key string, value any) error {
	switch key {
	case "name", "version", "description", "website":
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s: expected string", key)
		}
		switch key {
		case "name":
			plugin.Name = text
		case "version":
			plugin.Version = text
		case "description":
			plugin.Description = text
		case "website":
			plugin.Website = text
		}
	case "authors", "dorks":
		items, ok := value.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array", key)
		}
		if key == "dorks" {
			plugin.Dorks = items
			return nil
		}
		texts := make([]string, 0, len(items))
		for _, item := range items {
			text, ok := item.(string)
			if !ok {
				return fmt.Errorf("%s: expected string array", key)
			}
			texts = append(texts, text)
		}
		plugin.Authors = texts
	case "matches":
		if value == nil {
			return nil
		}
		items, ok := value.([]any)
		if !ok {
			return fmt.Errorf("matches: expected array")
		}
		for _, item := range items {
			match, ok := item.(map[string]any)
			if !ok {
				return fmt.Errorf("matches: expected objects")
			}
			plugin.Matches = append(plugin.Matches, match)
		}
	}
	return nil
}

type literalParser struct {
	source string
	pos    int
	depth  int
}

func (p *literalParser) space() {
	for p.pos < len(p.source) {
		if (p.pos == 0 || p.source[p.pos-1] == '\n') && strings.HasPrefix(p.source[p.pos:], "=begin") {
			end := strings.Index(p.source[p.pos:], "\n=end")
			if end < 0 {
				p.pos = len(p.source)
				return
			}
			p.pos += end + len("\n=end")
			continue
		}
		switch p.source[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		case '#':
			for p.pos < len(p.source) && p.source[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

func (p *literalParser) take(token string) bool {
	p.space()
	if strings.HasPrefix(p.source[p.pos:], token) {
		p.pos += len(token)
		return true
	}
	return false
}

func (p *literalParser) value() (any, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > 64 {
		return nil, fmt.Errorf("literal nesting exceeds 64")
	}
	left, err := p.atom()
	if err != nil {
		return nil, err
	}
	for {
		end := p.pos
		p.space()
		if p.pos == len(p.source) {
			p.pos = end
			return left, nil
		}
		plus := p.take("+")
		if !plus && p.source[p.pos] != '\'' && p.source[p.pos] != '"' {
			p.pos = end
			return left, nil
		}
		right, err := p.atom()
		if err != nil {
			return nil, err
		}
		leftText, leftString := left.(string)
		rightText, rightString := right.(string)
		if leftString && rightString {
			left = leftText + rightText
		} else if plus {
			left = map[string]any{"concat": []any{left, right}}
		} else {
			return nil, fmt.Errorf("adjacent non-string literals")
		}
	}
}

func (p *literalParser) atom() (any, error) {
	p.space()
	if p.pos == len(p.source) {
		return nil, fmt.Errorf("unexpected end of declaration")
	}
	for _, expression := range []string{"randstr()", "rand(36**8).to_s(36)"} {
		if strings.HasPrefix(p.source[p.pos:], expression) {
			p.pos += len(expression)
			return map[string]any{"random": "base36"}, nil
		}
	}
	switch p.source[p.pos] {
	case '\'', '"':
		return p.quoted()
	case '/':
		return p.pattern('/', '/')
	case '%':
		if strings.HasPrefix(p.source[p.pos:], "%r") && p.pos+2 < len(p.source) {
			p.pos += 2
			open := p.source[p.pos]
			close := open
			switch open {
			case '{':
				close = '}'
			case '(':
				close = ')'
			case '[':
				close = ']'
			case '<':
				close = '>'
			}
			return p.pattern(open, close)
		}
	case '[':
		p.pos++
		items := []any{}
		for !p.take("]") {
			item, err := p.value()
			if err != nil {
				return nil, err
			}
			items = append(items, item)
			if !p.take(",") && !p.take("]") {
				return nil, fmt.Errorf("expected array separator")
			} else if p.source[p.pos-1] == ']' {
				break
			}
		}
		return items, nil
	case '{':
		return p.object()
	case ':':
		p.pos++
		return p.identifier()
	default:
		start := p.pos
		if p.source[p.pos] == '-' {
			p.pos++
		}
		for p.pos < len(p.source) && p.source[p.pos] >= '0' && p.source[p.pos] <= '9' {
			p.pos++
		}
		if p.pos > start {
			if p.pos+1 < len(p.source) && p.source[p.pos] == '.' && p.source[p.pos+1] >= '0' && p.source[p.pos+1] <= '9' {
				p.pos++
				for p.pos < len(p.source) && p.source[p.pos] >= '0' && p.source[p.pos] <= '9' {
					p.pos++
				}
				return strconv.ParseFloat(p.source[start:p.pos], 64)
			}
			return strconv.Atoi(p.source[start:p.pos])
		}
		for _, keyword := range []struct {
			name  string
			value any
		}{{"nil", nil}, {"true", true}, {"false", false}} {
			if strings.HasPrefix(p.source[p.pos:], keyword.name) {
				p.pos += len(keyword.name)
				return keyword.value, nil
			}
		}
		// Ruby permits a bare hash as an array element, used by one dork.
		start = p.pos
		key, err := p.identifier()
		if err == nil && p.take(":") {
			value, err := p.value()
			if err != nil {
				return nil, err
			}
			return map[string]any{key: value}, nil
		}
		p.pos = start
	}
	return nil, fmt.Errorf("nonliteral expression at byte %d", p.pos)
}

func (p *literalParser) identifier() (string, error) {
	start := p.pos
	for p.pos < len(p.source) {
		c := p.source[p.pos]
		if !identifierByte(c) {
			break
		}
		p.pos++
	}
	if start == p.pos {
		return "", fmt.Errorf("expected identifier")
	}
	return p.source[start:p.pos], nil
}

func identifierByte(c byte) bool {
	switch {
	case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	default:
		return false
	}
}

func (p *literalParser) object() (any, error) {
	p.pos++
	result := make(map[string]any)
	for !p.take("}") {
		p.space()
		if p.pos == len(p.source) {
			return nil, fmt.Errorf("unterminated hash")
		}
		var key string
		if p.source[p.pos] == ':' || p.source[p.pos] == '\'' || p.source[p.pos] == '"' {
			value, err := p.value()
			if err != nil {
				return nil, err
			}
			var ok bool
			key, ok = value.(string)
			if !ok || !p.take("=>") {
				return nil, fmt.Errorf("expected hash key and =>")
			}
		} else {
			var err error
			key, err = p.identifier()
			if err != nil || !p.take(":") {
				return nil, fmt.Errorf("expected hash label")
			}
		}
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		result[key] = value
		if !p.take(",") {
			if p.take("}") {
				break
			}
			return nil, fmt.Errorf("expected hash separator")
		}
	}
	return result, nil
}

func (p *literalParser) quoted() (any, error) {
	quote := p.source[p.pos]
	p.pos++
	var result strings.Builder
	for p.pos < len(p.source) {
		c := p.source[p.pos]
		p.pos++
		if c == quote {
			return result.String(), nil
		}
		if c == '#' && quote == '"' && p.pos < len(p.source) && strings.ContainsRune("{@$", rune(p.source[p.pos])) {
			// The legacy Pro-Chat-Rooms declaration interpolates the unset
			// global output record separator ($\). It contributes no text.
			if strings.HasPrefix(p.source[p.pos:], "$\\") {
				p.pos += 2
				continue
			}
			return nil, fmt.Errorf("string interpolation")
		}
		if c != '\\' {
			result.WriteByte(c)
			continue
		}
		if p.pos == len(p.source) {
			return nil, fmt.Errorf("unterminated string escape")
		}
		c = p.source[p.pos]
		p.pos++
		if quote == '\'' {
			if c != '\\' && c != '\'' {
				result.WriteByte('\\')
			}
			result.WriteByte(c)
			continue
		}
		switch c {
		case 'n':
			result.WriteByte('\n')
		case 'r':
			result.WriteByte('\r')
		case 't':
			result.WriteByte('\t')
		case 'f':
			result.WriteByte('\f')
		case 'v':
			result.WriteByte('\v')
		case 'a':
			result.WriteByte('\a')
		case 'b':
			result.WriteByte('\b')
		case 'e':
			result.WriteByte(27)
		case 's':
			result.WriteByte(' ')
		case '\n':
			continue
		case 'u', 'x', 'M', 'C', 'c', '0', '1', '2', '3', '4', '5', '6', '7':
			return nil, fmt.Errorf("escape \\%c requires explicit conversion", c)
		default:
			result.WriteByte(c)
		}
	}
	return nil, fmt.Errorf("unterminated string")
}

func (p *literalParser) pattern(open, close byte) (any, error) {
	p.pos++
	start := p.pos
	nesting := 1
	for p.pos < len(p.source) {
		c := p.source[p.pos]
		p.pos++
		if c == '\\' {
			if p.pos < len(p.source) {
				p.pos++
			}
			continue
		}
		if c == open && open != close {
			nesting++
		}
		if c != close {
			continue
		}
		nesting--
		if nesting != 0 {
			continue
		}
		source := p.source[start : p.pos-1]
		options := 0
		for _, char := range source {
			if char > 127 {
				options |= 16
				break
			}
		}
		for p.pos < len(p.source) {
			switch p.source[p.pos] {
			case 'i':
				options |= 1
			case 'x':
				options |= 2
			case 'm':
				options |= 4
			case 'u', 'e', 's', 'n':
				return nil, fmt.Errorf("regexp encoding flag requires explicit conversion")
			case 'o':
				// A literal without interpolation is already compiled once.
			default:
				return map[string]any{"regexp": source, "options": options}, nil
			}
			p.pos++
		}
		return map[string]any{"regexp": source, "options": options}, nil
	}
	return nil, fmt.Errorf("unterminated regexp")
}
