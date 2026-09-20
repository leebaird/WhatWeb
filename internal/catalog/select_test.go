package catalog

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCustomSelectionAndRejection(t *testing.T) {
	all := []Plugin{{Name: "A", Source: "plugins/a.rb"}, {Name: "B", Source: "my-plugins/b.rb"}, {Name: "C", Source: "plugins-disabled/c.rb"}}
	for spec, want := range map[string]int{"": 2, "+": 3, "A": 1, "-A": 1, "+plugins-disabled": 3, "plugins-disabled": 1} {
		got, err := Select(all, spec)
		if err != nil || len(got) != want {
			t.Errorf("%q: %v %v", spec, got, err)
		}
	}
	file := filepath.Join(t.TempDir(), "detector.json")
	for _, definition := range []string{`{"name":"Unsafe","programs":{"passive":{"op":"nil"}},"matches":[{"text":"x"}]}`, `{"name":"Unknown","matches":[{"typo":"x"}]}`, `{"name":"Extra","matches":[{"text":"x"}]} {}`} {
		if err := os.WriteFile(file, []byte(definition), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadCustom(file); err == nil {
			t.Errorf("accepted %s", definition)
		}
	}
}
