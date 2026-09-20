package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/leebaird/WhatWeb/internal/fingerprint"
)

type choice struct {
	name        string
	modifier    byte
	file        bool
	definitions []Plugin
}

func Select(all []Plugin, selection string) ([]Plugin, error) {
	if selection == "" {
		return defaults(all), nil
	}
	if selection == "+" {
		selection = "+plugins-disabled"
	}
	var choices []choice
	hasPlainFile, hasPlainName := false, false
	for token := range strings.SplitSeq(selection, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			return nil, errors.New("empty plugin selection")
		}
		c := choice{name: token}
		if token[0] == '+' || token[0] == '-' {
			c.modifier = token[0]
			c.name = token[1:]
		}
		c.name = strings.TrimSuffix(strings.TrimPrefix(c.name, "./"), "/")
		switch c.name {
		case "plugins", "plugins-disabled", "my-plugins":
			c.file = true
			for _, definition := range all {
				if strings.HasPrefix(definition.Source, c.name+"/") {
					c.definitions = append(c.definitions, definition)
				}
			}
		default:
			for _, definition := range all {
				modern := strings.TrimSuffix(definition.Source, ".rb") + ".json"
				if c.name == modern || c.name == definition.Source {
					c.file = true
					c.definitions = append(c.definitions, definition)
				}
			}
			if !c.file {
				if info, err := os.Stat(c.name); err == nil {
					c.file = true
					files := []string{c.name}
					if info.IsDir() {
						files, err = filepath.Glob(filepath.Join(c.name, "*.json"))
						if err != nil {
							return nil, err
						}
					}
					for _, file := range files {
						definition, err := ReadCustom(file)
						if err != nil {
							return nil, err
						}
						c.definitions = append(c.definitions, definition)
					}
				} else if strings.ContainsAny(c.name, "/\\") || strings.HasSuffix(c.name, ".json") {
					return nil, fmt.Errorf("plugin file does not exist: %s", c.name)
				}
			}
		}
		if c.modifier == 0 {
			if c.file {
				hasPlainFile = true
			} else {
				hasPlainName = true
			}
		}
		choices = append(choices, c)
	}
	var pool []Plugin
	if !hasPlainFile || hasPlainName {
		pool = defaults(all)
	}
	var explicitNames []string
	for _, modifier := range []byte{0, '+', '-'} {
		for _, c := range choices {
			if !c.file || c.modifier != modifier {
				continue
			}
			if modifier == '-' {
				pool = slices.DeleteFunc(pool, func(p Plugin) bool {
					return slices.ContainsFunc(c.definitions, func(other Plugin) bool { return p.Source == other.Source })
				})
				continue
			}
			pool = append(pool, c.definitions...)
			if c.name != "plugins" && c.name != "plugins-disabled" && c.name != "my-plugins" {
				for _, p := range c.definitions {
					explicitNames = append(explicitNames, strings.ToLower(p.Name))
				}
			}
		}
	}
	selected := make(map[string]bool)
	if !hasPlainName {
		for _, p := range pool {
			selected[strings.ToLower(p.Name)] = true
		}
	}
	for _, c := range choices {
		if !c.file {
			selected[strings.ToLower(c.name)] = c.modifier != '-'
		}
	}
	for _, name := range explicitNames {
		selected[name] = true
	}
	var result []Plugin
	found := make(map[string]bool)
	for _, p := range pool {
		key := strings.ToLower(p.Name)
		if selected[key] {
			result = append(result, p)
			found[key] = true
		}
	}
	for name, enabled := range selected {
		if enabled && !found[name] {
			return nil, fmt.Errorf("plugin not found: %s", name)
		}
	}
	if len(result) == 0 {
		return nil, errors.New("no plugins selected")
	}
	return result, nil
}
func defaults(all []Plugin) []Plugin {
	var result []Plugin
	for _, p := range all {
		if strings.HasPrefix(p.Source, "plugins/") || strings.HasPrefix(p.Source, "my-plugins/") {
			result = append(result, p)
		}
	}
	return result
}

func ReadCustom(path string) (Plugin, error) {
	file, err := os.Open(path) // #nosec G304 -- explicit user-selected JSON definition, never executable code.
	if err != nil {
		return Plugin{}, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 4<<20+1))
	if err != nil {
		return Plugin{}, err
	}
	if len(data) > 4<<20 {
		return Plugin{}, errors.New("custom plugin exceeds 4 MiB")
	}
	var p Plugin
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&p); err != nil {
		return Plugin{}, fmt.Errorf("decode custom plugin: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return Plugin{}, errors.New("extra data after custom plugin")
	}
	p.Source = path
	if err := ValidateCustom(p); err != nil {
		return Plugin{}, err
	}
	return p, nil
}
func ValidateCustom(p Plugin) error {
	if p.Name == "" || len(p.Name) > 255 || strings.ContainsAny(p.Name, "\r\n\x00") {
		return errors.New("custom plugin requires a valid name")
	}
	if len(p.Programs)+len(p.Hooks)+len(p.Pending)+len(p.HookPending) > 0 || p.Native != "" {
		return errors.New("custom plugins must contain declarative matches; executable hooks are not accepted")
	}
	if len(p.Matches) == 0 || len(p.Matches) > 10000 {
		return errors.New("custom plugin requires between 1 and 10000 matches")
	}
	for _, rule := range p.Matches {
		for key := range rule {
			switch key {
			case "name", "certainty", "text", "regexp", "version", "os", "string", "account", "model", "firmware", "module", "filepath", "offset", "search", "url", "status", "md5", "tagpattern", "ghdb":
			default:
				return fmt.Errorf("unknown custom match field %q", key)
			}
		}
		if _, err := fingerprint.CompileRule(rule); err != nil {
			return err
		}
	}
	return nil
}
func Inline(definition string) (Plugin, error) {
	p := Plugin{Name: "Custom-Plugin", Description: "User defined", Authors: []string{"User"}}
	data := []byte(definition)
	if len(data) > 1<<20 {
		return p, errors.New("inline plugin exceeds 1 MiB")
	}
	var rule map[string]any
	if err := json.Unmarshal(data, &rule); err != nil {
		return p, errors.New("--custom-plugin requires a JSON match object")
	}
	p.Matches = []map[string]any{rule}
	return p, ValidateCustom(p)
}
func Grep(pattern string) (Plugin, error) {
	rule := map[string]any{"text": pattern}
	if strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") && len(pattern) >= 2 {
		rule = map[string]any{"regexp": map[string]any{"regexp": pattern[1 : len(pattern)-1], "options": 0}}
	}
	p := Plugin{Name: "Grep", Description: "User defined output filter", Matches: []map[string]any{rule}}
	return p, ValidateCustom(p)
}
