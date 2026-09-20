// Package catalog contains the bundled detector definitions and provenance.
package catalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/leebaird/WhatWeb/internal/program"
)

type Catalog struct {
	Schema  int      `json:"schema"`
	Plugins []Plugin `json:"plugins"`
}

type Plugin struct {
	Source      string                   `json:"source"`
	SHA256      string                   `json:"sha256"`
	Name        string                   `json:"name"`
	Authors     []string                 `json:"authors"`
	Version     string                   `json:"version"`
	Description string                   `json:"description"`
	Website     string                   `json:"website,omitempty"`
	Dorks       []any                    `json:"dorks,omitempty"`
	Matches     []map[string]any         `json:"matches"`
	Hooks       []string                 `json:"hooks"`
	Pending     []string                 `json:"pending"`
	Programs    map[string]*program.Node `json:"programs,omitempty"`
	HookPending []string                 `json:"hook_pending,omitempty"`
	Corrections []string                 `json:"corrections,omitempty"`
	Native      string                   `json:"native,omitempty"`
}

//go:embed data/plugins.json
var bundled []byte

func Bundled() (Catalog, error) {
	var result Catalog
	decoder := json.NewDecoder(bytes.NewReader(bundled))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return result, fmt.Errorf("decode bundled detectors: %w", err)
	}
	if result.Schema != 1 {
		return result, fmt.Errorf("unsupported detector schema %d", result.Schema)
	}
	return result, nil
}
