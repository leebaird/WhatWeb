package migration

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestLiteralDeclarations(t *testing.T) {
	source := `Plugin.define do
name "Example"
authors ["Author"]
version "1"
description "Unicode café\nnewline"
matches [
  # A comment containing ] must not terminate the array.
  {:text => 'it\'s literal\n', :version => /Example ([0-9.]+)\/x/im, :offset => -1},
  {string: "line\tvalue", regexp: %r{a/b}i},
]
passive do
  File.write("must-not-exist", "never execute")
end
end`
	plugin, err := Parse("plugins/example.rb", source)
	if err != nil {
		t.Fatal(err)
	}
	if len(plugin.Pending) != 0 || len(plugin.Matches) != 2 || len(plugin.Hooks) != 1 {
		t.Fatalf("unexpected inventory: %+v", plugin)
	}
	if plugin.Description != "Unicode café\nnewline" || plugin.Matches[0]["text"] != "it's literal\\n" {
		t.Fatalf("string semantics changed: %+v", plugin)
	}
	expression := plugin.Matches[0]["version"].(map[string]any)
	if expression["options"] != 5 || expression["regexp"] != `Example ([0-9.]+)\/x` {
		t.Fatalf("regexp changed: %v", expression)
	}
}

func TestUnsupportedDeclarationsAreExplicit(t *testing.T) {
	for _, expression := range []string{"[{text: system('touch /tmp/no')}]", "[{text: \"#{execute()}\"}]", "[{url: unknown()}]"} {
		plugin, err := Parse("plugins/example.rb", "name \"Example\"\nmatches "+expression)
		if err != nil {
			t.Fatal(err)
		}
		if len(plugin.Pending) == 0 {
			t.Fatalf("silently accepted executable declaration: %s", expression)
		}
	}
}

func TestDeterministicInventory(t *testing.T) {
	files := fstest.MapFS{
		"plugins/z.rb": &fstest.MapFile{Data: []byte("name 'Z'\nmatches []")},
		"plugins/a.rb": &fstest.MapFile{Data: []byte("name 'A'\nmatches []")},
	}
	catalog, err := Import(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Plugins) != 2 || catalog.Plugins[0].Name != "A" || len(catalog.Plugins[0].SHA256) != 64 {
		t.Fatalf("unexpected inventory: %+v", catalog)
	}
}

func TestIndentedDeclarations(t *testing.T) {
	plugin, err := Parse("plugins/test.rb", "  name 'Test'\n  authors ['Author']\n  description 'Description'\n  matches [{text: 'x'}]\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(plugin.Authors) != 1 || plugin.Description != "Description" || len(plugin.Matches) != 1 {
		t.Fatalf("indented declarations were lost: %+v", plugin)
	}
}

func FuzzLiteralParser(f *testing.F) {
	for _, seed := range []string{"[]", "{}", "{", "[", "'a'", `[{text: "x"}]`, `[{version: /a(b)/i}]`, strings.Repeat("[", 65)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		parser := literalParser{source: input}
		_, _ = parser.value()
	})
}
