// Package output serializes scan results in the supported report formats.
package output

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/leebaird/WhatWeb/internal/detector"
)

type Record struct {
	Target        string                    `json:"target"`
	HTTPStatus    *int                      `json:"http_status"`
	RequestConfig map[string]any            `json:"request_config"`
	Plugins       map[string]map[string]any `json:"plugins"`
}

var Fields = []string{"version", "os", "string", "account", "model", "firmware", "module", "filepath"}

func NewRecord(target string, status int, results detector.Results) Record {
	record := Record{Target: target, RequestConfig: make(map[string]any), Plugins: make(map[string]map[string]any)}
	if status != 0 {
		record.HTTPStatus = &status
	}
	for name, matches := range results {
		if len(matches) == 0 {
			continue
		}
		fields := make(map[string]any)
		certainty := 0.0
		for _, match := range matches {
			value := 100.0
			switch n := match["certainty"].(type) {
			case int:
				value = float64(n)
			case float64:
				value = n
			}
			certainty = max(certainty, value)
		}
		if certainty != 100 {
			fields["certainty"] = certainty
		}
		for _, field := range Fields {
			var values []any
			for _, match := range matches {
				flatten(match[field], &values)
			}
			slices.SortFunc(values, compare)
			values = slices.CompactFunc(values, func(a, b any) bool { return compare(a, b) == 0 })
			if len(values) > 0 {
				fields[field] = values
			}
		}
		record.Plugins[name] = fields
	}
	return record
}

func flatten(value any, result *[]any) {
	switch value := value.(type) {
	case nil:
	case []any:
		for _, v := range value {
			flatten(v, result)
		}
	case []string:
		for _, v := range value {
			*result = append(*result, v)
		}
	case string, int, float64, bool:
		*result = append(*result, value)
		// Pattern declarations describe how a rule matched, not an extracted value.
	}
}
func compare(a, b any) int {
	classA, numberA := valueClass(a)
	classB, numberB := valueClass(b)
	if order := cmp.Compare(classA, classB); order != 0 {
		return order
	}
	if classA == 0 {
		return cmp.Compare(numberA, numberB)
	}
	return cmp.Compare(fmt.Sprint(a), fmt.Sprint(b))
}

// Keep JSON types distinct: numeric 2 and string "2" are separate observations.
// Ordering numbers numerically and other types separately is transitive even
// when a detector mixes numbers, strings, and booleans in the same field.
func valueClass(value any) (int, float64) {
	switch value := value.(type) {
	case int:
		return 0, float64(value)
	case float64:
		return 0, value
	case string:
		return 1, 0
	default:
		return 2, 0
	}
}
