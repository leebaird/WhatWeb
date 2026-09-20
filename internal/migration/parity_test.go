package migration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/output"
	"github.com/leebaird/WhatWeb/internal/program"
)

type parityFixture struct {
	Expected map[string]map[string]any `json:"expected,omitempty"`
	Path     string                    `json:"path,omitempty"`
	Name     string
	Body     string
	Headers  http.Header
	Status   int
}

// The optional reference check executes the original application, never plugin
// source supplied by a target. All HTTP traffic stays on a loopback server.
func TestReferenceDetectors(t *testing.T) {
	reference := os.Getenv("WHATWEB_REFERENCE")
	if reference == "" {
		t.Skip("set WHATWEB_REFERENCE to the original executable for migration comparison")
	}
	reference, err := filepath.Abs(reference)
	if err != nil {
		t.Fatal(err)
	}
	data, err := catalog.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	var definitions []catalog.Plugin
	for _, plugin := range data.Plugins {
		if strings.HasPrefix(plugin.Source, "plugins/") {
			definitions = append(definitions, plugin)
		}
	}
	fixtures := makeFixtures(definitions)
	if n, _ := strconv.Atoi(os.Getenv("WHATWEB_FIXTURE_LIMIT")); n > 0 && n < len(fixtures) {
		fixtures = fixtures[:n]
	}
	engine, err := detector.New(definitions)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil || index < 0 || index >= len(fixtures) {
			http.NotFound(w, r)
			return
		}
		fixture := fixtures[index]
		for key, values := range fixture.Headers {
			w.Header()[key] = slices.Clone(values)
		}
		w.Header()["Date"] = nil
		w.WriteHeader(fixture.Status)
		_, _ = w.Write([]byte(fixture.Body))
	}))
	defer server.Close()
	dir := t.TempDir()
	input := filepath.Join(dir, "targets.txt")
	report := filepath.Join(dir, "reference.json")
	var targets strings.Builder
	for i := range fixtures {
		fmt.Fprintf(&targets, "%s/%d\n", server.URL, i)
	}
	if err := os.WriteFile(input, []byte(targets.String()), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), reference, "-i", input, "--log-json", report, "--color=never", "--quiet", "--follow-redirect=never", "--no-cookies", "--max-threads=4") // #nosec G204 G702 -- explicit local reference executable selected by the developer.
	cmd.Dir = filepath.Dir(reference)
	logs, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reference: %v\n%s", err, logs)
	}
	if len(logs) > 0 {
		t.Logf("reference diagnostics: %.2000s", logs)
	}
	raw, err := os.ReadFile(report) // #nosec G304 -- report path is inside t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	var records []output.Record
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != len(fixtures) {
		t.Logf("reference returned %d of %d fixtures; missing results require a documented legacy bug decision", len(records), len(fixtures))
	}
	mismatches := 0
	seen := make(map[int]bool)
	for _, want := range records {
		u, err := url.Parse(want.Target)
		if err != nil {
			t.Fatal(err)
		}
		index, err := strconv.Atoi(strings.TrimPrefix(u.Path, "/"))
		if err != nil {
			t.Fatal(err)
		}
		fixture := fixtures[index]
		seen[index] = true
		// Read through HTTP so Go sees the same automatic headers as the reference.
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		target := fingerprint.NewTarget(u, fixture.Status, response.Header, []byte(fixture.Body), "")
		results, err := engine.Detect(context.Background(), target, netip.MustParseAddr("127.0.0.1"), 1, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := output.NewRecord(want.Target, fixture.Status, results)
		// Normalize numeric types through JSON before comparing contracts.
		serialized, _ := json.Marshal(got)
		_ = json.Unmarshal(serialized, &got)
		fixtures[index].Headers = response.Header
		fixtures[index].Expected = maps.Clone(want.Plugins)
		fixtures[index].Path = u.Path
		for _, definition := range definitions {
			if len(definition.Corrections) > 0 {
				if fields, ok := got.Plugins[definition.Name]; ok {
					fixtures[index].Expected[definition.Name] = fields
				} else {
					delete(fixtures[index].Expected, definition.Name)
				}
			}
		}
		for _, definition := range definitions {
			if len(definition.Corrections) > 0 {
				delete(got.Plugins, definition.Name)
				delete(want.Plugins, definition.Name)
			}
		}
		if !reflect.DeepEqual(got.Plugins, want.Plugins) {
			mismatches++
			if mismatches <= 30 {
				a, _ := json.Marshal(got.Plugins)
				b, _ := json.Marshal(want.Plugins)
				t.Logf("%s (%d):\ngot %s\nwant %s", fixture.Name, index, a, b)
			}
		}
	}
	if mismatches > 0 {
		t.Fatalf("%d of %d fixture results differ", mismatches, len(fixtures))
	}
	for i, fixture := range fixtures {
		if seen[i] {
			continue
		}
		t.Logf("reference did not report fixture %d: %s", i, fixture.Name)
		if fixture.Name != "Advanced-Guestbook" {
			t.Fatalf("unexplained missing reference fixture %s", fixture.Name)
		}
		u, _ := url.Parse(fmt.Sprintf("http://127.0.0.1/%d", i))
		result, err := engine.Detect(t.Context(), fingerprint.NewTarget(u, fixture.Status, fixture.Headers, []byte(fixture.Body), ""), netip.MustParseAddr("127.0.0.1"), 1, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		fixtures[i].Path = u.Path
		fixtures[i].Expected = output.NewRecord(u.String(), fixture.Status, result).Plugins
	}
	if path := os.Getenv("WHATWEB_PARITY_OUTPUT"); path != "" {
		data, err := json.MarshalIndent(fixtures, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0600); err != nil { // #nosec G703 -- explicit developer-selected fixture output path.
			t.Fatal(err)
		}
	}
	t.Logf("%d detector fixtures match the reference", len(records))
}

func makeFixtures(definitions []catalog.Plugin) []parityFixture {
	fixtures := []parityFixture{{Name: "negative", Body: "<html><title>Negative fixture</title></html>", Status: 200, Headers: http.Header{"Content-Type": {"text/html"}}}}
	for _, plugin := range definitions {
		examples := []string{}
		headers := make(http.Header)
		add := func(text, search string) {
			if text == "" || len(text) > 32<<10 {
				return
			}
			if after, ok := strings.CutPrefix(search, "headers["); ok {
				key := strings.TrimSuffix(after, "]")
				if !strings.ContainsAny(text, "\r\n\x00") {
					headers.Add(key, text)
				}
			} else {
				examples = append(examples, text)
			}
		}
		for _, rule := range plugin.Matches {
			search, _ := rule["search"].(string)
			for _, value := range rule {
				if pattern, ok := value.(map[string]any); ok {
					if source, ok := pattern["regexp"].(string); ok {
						add(witness(source), search)
					}
				}
			}
			if text, ok := rule["text"].(string); ok {
				add(text, search)
			}
		}
		var walk func(*program.Node, string)
		walk = func(node *program.Node, search string) {
			if node == nil {
				return
			}
			if len(node.Args) > 0 && (node.Op == "binary" || node.Op == "call") {
				receiver := node.Args[0]
				if receiver != nil && receiver.Op == "index" && len(receiver.Args) == 2 && receiver.Args[0].Text == "@headers" && receiver.Args[1].Op == "string" {
					search = "headers[" + receiver.Args[1].Text + "]"
				}
			}
			if node.Op == "regex" {
				add(witness(node.Text), search)
			}
			for _, arg := range node.Args {
				walk(arg, search)
			}
		}
		walk(plugin.Programs["passive"], "")
		if len(examples) == 0 && len(headers) == 0 {
			continue
		}
		if headers.Get("Content-Type") == "" {
			headers.Set("Content-Type", "text/html")
		}
		fixtures = append(fixtures, parityFixture{Name: plugin.Name, Body: strings.Join(examples, "\n"), Status: 200, Headers: headers})
	}
	return fixtures
}

func witness(source string) string {
	// Patterns that need a non-RE2 feature are covered by explicit fixtures.
	re, err := syntax.Parse(source, syntax.Perl)
	if err != nil {
		return ""
	}
	var visit func(*syntax.Regexp) string
	visit = func(r *syntax.Regexp) string {
		switch r.Op {
		case syntax.OpLiteral:
			return string(r.Rune)
		case syntax.OpCharClass:
			for _, preferred := range []rune{'a', '1', 'A', ' ', '_', '/', '.'} {
				for i := 0; i < len(r.Rune); i += 2 {
					if preferred >= r.Rune[i] && preferred <= r.Rune[i+1] {
						return string(preferred)
					}
				}
			}
			if len(r.Rune) > 0 {
				return string(r.Rune[0])
			}
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return "a"
		case syntax.OpCapture:
			return visit(r.Sub[0])
		case syntax.OpConcat:
			var result strings.Builder
			for _, sub := range r.Sub {
				result.WriteString(visit(sub))
			}
			return result.String()
		case syntax.OpAlternate:
			return visit(r.Sub[0])
		case syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
			return visit(r.Sub[0])
		case syntax.OpRepeat:
			if r.Min <= 128 {
				return strings.Repeat(visit(r.Sub[0]), max(1, r.Min))
			}
		}
		return ""
	}
	return visit(re)
}
