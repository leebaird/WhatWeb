package detector

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"testing"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/httpx"
	"github.com/leebaird/WhatWeb/internal/program"
)

func TestAggressionGatesAndProbeOrder(t *testing.T) {
	p := catalog.Plugin{Name: "Fixture", Matches: []map[string]any{{"text": "marker"}, {"url": "b", "text": "probe", "version": "B"}, {"url": "/a", "text": "probe", "version": "A"}, {"url": "/a", "text": "probe", "version": "A2"}}}
	for _, tt := range []struct {
		level int
		body  string
		want  []string
	}{{1, "marker", nil}, {3, "absent", nil}, {3, "marker", []string{"/a", "/a", "/base/b"}}, {4, "absent", []string{"/a", "/a", "/base/b"}}} {
		t.Run(fmt.Sprintf("%d/%s", tt.level, tt.body), func(t *testing.T) {
			engine, err := New([]catalog.Plugin{p})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse("http://example.test/base/")
			var paths []string
			results, err := engine.Detect(t.Context(), fingerprint.NewTarget(u, 200, nil, []byte(tt.body), ""), netip.Addr{}, tt.level, func(_ context.Context, req httpx.Request) (*httpx.Response, error) {
				paths = append(paths, req.URL.Path)
				return &httpx.Response{URL: req.URL, Status: 200, Header: make(http.Header), Body: []byte("probe")}, nil
			}, func(_ string, err error) { t.Error(err) })
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(paths, tt.want) {
				t.Fatalf("paths=%v want=%v", paths, tt.want)
			}
			if len(tt.want) > 0 && len(results["Fixture"]) < 3 {
				t.Fatalf("missing active matches: %v", results)
			}
		})
	}
}
func TestVersionTableRequestsOnceAndKeepsTies(t *testing.T) {
	u, _ := url.Parse("http://example.test/base/")
	table := program.Object()
	for _, version := range []string{"2.0", "1.0"} {
		table.Set(version, program.Array(program.Array(program.Text("file"), program.Text("900150983cd24fb0d6963f7d28e17f72"))))
	}
	table.Set("0.5", program.Array(program.Array(program.Text("file"), program.Text("not-a-match"))))
	requests := 0
	h := host{target: fingerprint.NewTarget(u, 200, nil, nil, ""), fetch: func(_ context.Context, req httpx.Request) (*httpx.Response, error) {
		requests++
		if req.URL.Path != "/base/file" {
			t.Error(req.URL)
		}
		return &httpx.Response{URL: req.URL, Status: 200, Body: []byte("abc")}, nil
	}}
	got, err := h.versionMatches(t.Context(), []*program.Value{program.Text("Fixture"), table, uriValue(u)})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 1 || len(got.Items) != 2 || got.Items[0].String() != "1.0" || got.Items[1].String() != "2.0" {
		t.Fatalf("requests=%d versions=%#v", requests, got)
	}
}
func TestBundledWordPressAggressiveProbe(t *testing.T) {
	data, err := catalog.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	var definitions []catalog.Plugin
	for _, p := range data.Plugins {
		if p.Name == "WordPress" {
			definitions = append(definitions, p)
		}
	}
	engine, err := New(definitions)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://example.test/")
	paths := make(map[string]bool)
	results, err := engine.Detect(t.Context(), fingerprint.NewTarget(u, 200, nil, nil, ""), netip.Addr{}, 4, func(_ context.Context, req httpx.Request) (*httpx.Response, error) {
		paths[req.URL.Path] = true
		body := "not found"
		if req.URL.Path == "/readme.html" {
			body = "<h1>WordPress Version 6.8.0</h1>"
		}
		return &httpx.Response{URL: req.URL, Status: 200, Body: []byte(body)}, nil
	}, func(_ string, err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	if !paths["/wp-login.php"] || !paths["/readme.html"] {
		t.Fatal(paths)
	}
	found := false
	for _, m := range results["WordPress"] {
		if versions, ok := m["version"].([]string); ok {
			for _, v := range versions {
				if v == "6.8.0" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("missing active version: %v", results)
	}
}
