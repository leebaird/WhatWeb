package migration

import (
	"testing"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
)

func TestAllImportedLiteralRulesCompile(t *testing.T) {
	catalog, err := catalog.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	for _, plugin := range catalog.Plugins {
		if len(plugin.Pending) != 0 {
			t.Errorf("%s: %v", plugin.Source, plugin.Pending)
		}
		for i, fields := range plugin.Matches {
			if _, err := fingerprint.CompileRule(fields); err != nil {
				t.Errorf("%s rule %d: %v", plugin.Source, i+1, err)
			}
		}
	}
}
