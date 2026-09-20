// Package detector combines literal fingerprints and bounded detector programs.
package detector

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/geodata"
	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/program"
)

type FetchFunc func(context.Context, httpx.Request) (*httpx.Response, error)
type Diagnostic func(plugin string, err error)
type Results map[string][]fingerprint.Match

type Detector struct {
	Definition catalog.Plugin
	rules      []fingerprint.Rule
	mu         sync.Mutex
	variables  *program.Value
	country    *geodata.Database
}

type Engine struct{ plugins []*Detector }

// SetCountryDatabase selects an explicit local database before scanning starts.
// The database and engine configuration must remain immutable while scanning.
func (e *Engine) SetCountryDatabase(database *geodata.Database) {
	for _, plugin := range e.plugins {
		plugin.country = database
	}
}

func New(definitions []catalog.Plugin) (*Engine, error) {
	engine := &Engine{}
	last := make(map[string]int)
	for i, definition := range definitions {
		last[definition.Name] = i
	}
	for i, definition := range definitions {
		if definition.Name == "" {
			return nil, errors.New("empty detector name")
		}
		// Loading order determines duplicate names in the reference registry.
		if last[definition.Name] != i {
			continue
		}
		if len(definition.Pending)+len(definition.HookPending) > 0 {
			return nil, fmt.Errorf("detector %s has unconverted rules", definition.Name)
		}
		if definition.Native != "" && definition.Native != "country" && definition.Native != "charset" && definition.Native != "sophos-redirect" {
			return nil, fmt.Errorf("unknown native detector %q", definition.Native)
		}
		d := &Detector{Definition: definition, variables: program.Object()}
		for _, fields := range definition.Matches {
			rule, err := fingerprint.CompileRule(fields)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", definition.Name, err)
			}
			d.rules = append(d.rules, rule)
		}
		for _, code := range definition.Programs {
			if err := program.Prepare(code); err != nil {
				return nil, fmt.Errorf("%s: %w", definition.Name, err)
			}
		}
		if code := definition.Programs["startup"]; code != nil {
			state := program.State{Context: context.Background(), Vars: map[string]*program.Value{"@variables": d.variables}}
			if _, err := state.Run(code); err != nil {
				return nil, fmt.Errorf("%s startup: %w", definition.Name, err)
			}
			d.variables = state.Vars["@variables"]
		}
		engine.plugins = append(engine.plugins, d)
	}
	slices.SortFunc(engine.plugins, func(a, b *Detector) int { return strings.Compare(a.Definition.Name, b.Definition.Name) })
	return engine, nil
}

func (e *Engine) Detect(ctx context.Context, target fingerprint.Target, ip netip.Addr, aggression int, fetch FetchFunc, diagnostic Diagnostic) (Results, error) {
	if aggression != 1 && aggression != 3 && aggression != 4 {
		return nil, errors.New("aggression must be 1, 3, or 4")
	}
	results := make(Results)
	for _, d := range e.plugins {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		matches, err := d.detect(ctx, target, ip, aggression, fetch, diagnostic)
		if err != nil && diagnostic != nil {
			diagnostic(d.Definition.Name, err)
		}
		if err != nil {
			continue
		}
		if len(matches) != 0 {
			results[d.Definition.Name] = matches
		}
	}
	return results, nil
}

func (d *Detector) detect(ctx context.Context, target fingerprint.Target, ip netip.Addr, aggression int, fetch FetchFunc, diagnostic Diagnostic) ([]fingerprint.Match, error) {
	if d.Definition.Programs["startup"] != nil {
		d.mu.Lock()
		defer d.mu.Unlock()
	}
	var matches []fingerprint.Match
	for _, rule := range d.rules {
		values, err := rule.MatchChecked(target)
		if err != nil {
			return nil, err
		}
		matches = append(matches, values...)
	}
	host := &host{target: target, ip: ip, fetch: fetch, diagnostic: diagnostic, plugin: d.Definition.Name}
	state := program.State{Context: ctx, Host: host, Vars: variables(target, ip, d.variables)}
	run := func(kind string) error {
		code := d.Definition.Programs[kind]
		if code == nil {
			return nil
		}
		value, err := state.Run(code)
		if err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
		additions, err := toMatches(value)
		if err != nil {
			return err
		}
		matches = append(matches, additions...)
		return nil
	}
	if d.Definition.Native == "country" && d.country != nil {
		if code := d.country.Lookup(ip); code != "" {
			name := countries[code]
			if name == "" {
				name = code
			}
			matches = append(matches, fingerprint.Match{"string": name, "module": code, "certainty": 100})
		}
	} else {
		matches = append(matches, native(d.Definition.Native, target, ip)...)
	}
	if err := run("passive"); err != nil {
		return matches, err
	}
	if aggression == 1 || (aggression == 3 && len(matches) == 0) {
		return matches, nil
	}
	if err := run("aggressive"); err != nil {
		return matches, err
	}
	probes := slices.Clone(d.rules)
	slices.SortStableFunc(probes, func(a, b fingerprint.Rule) int { return strings.Compare(a.URL(), b.URL()) })
	for _, rule := range probes {
		if rule.URL() == "" {
			continue
		}
		response, err := host.request(ctx, rule.URL(), "GET", nil)
		if err != nil {
			if diagnostic != nil {
				diagnostic(d.Definition.Name, err)
			}
			continue
		}
		values, err := rule.MatchChecked(fingerprint.NewTarget(response.URL, response.Status, response.Header, response.Body, response.RawHeaders))
		if err != nil {
			return nil, err
		}
		matches = append(matches, values...)
	}
	return matches, nil
}

func variables(target fingerprint.Target, ip netip.Addr, shared *program.Value) map[string]*program.Value {
	vars := map[string]*program.Value{
		"@body": program.Text(target.Body), "@headers": headerValue(target.Headers), "@status": program.Number(float64(target.Status)),
		"@md5sum": program.Text(target.MD5), "@tagpattern": program.Text(target.TagPattern),
		"@raw_response": program.Text(target.RawResponse), "@raw_headers": program.Text(target.RawHeaders), "@variables": shared,
	}
	if target.Status == 0 {
		vars["@status"] = nil
	}
	if target.URL != nil {
		vars["@base_uri"] = uriValue(target.URL)
	}
	if ip.IsValid() {
		vars["@ip"] = program.Text(ip.String())
	}
	if target.IPName != "" {
		vars["@ip"] = program.Text(target.IPName)
	}
	return vars
}

func uriValue(u *url.URL) *program.Value {
	return &program.Value{Kind: "uri", Text: u.String(), Native: u}
}
func headerValue(headers map[string]string) *program.Value {
	result := program.Object()
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		result.Set(key, program.Text(headers[key]))
	}
	return result
}
func toMatches(value *program.Value) ([]fingerprint.Match, error) {
	if value == nil {
		return nil, nil
	}
	if value.Kind != "array" {
		return nil, errors.New("detector must return an array of matches")
	}
	var matches []fingerprint.Match
	for _, item := range value.Items {
		if item == nil || item.Kind != "object" {
			return nil, errors.New("detector returned a non-object match")
		}
		fields := make(fingerprint.Match)
		for key, val := range item.Fields {
			fields[key] = nativeValue(val)
		}
		if fields["certainty"] == nil {
			fields["certainty"] = 100
		}
		matches = append(matches, fields)
	}
	return matches, nil
}
func nativeValue(value *program.Value) any {
	if value == nil {
		return nil
	}
	switch value.Kind {
	case "string", "symbol":
		return value.Text
	case "number":
		return value.Number
	case "bool":
		return value.Bool
	case "array":
		result := make([]any, len(value.Items))
		for i, item := range value.Items {
			result[i] = nativeValue(item)
		}
		return result
	case "regex":
		return map[string]any{"regexp": value.Regex.Source, "options": value.Regex.Options}
	default:
		return nil
	}
}
