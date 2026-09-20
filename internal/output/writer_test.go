package output

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/scanner"
)

func TestMixedValuesKeepDistinctJSONTypes(t *testing.T) {
	results := detector.Results{"Fixture": {{"version": []any{10, "2", 2, "10", float64(2), true, "true"}}}}
	got := NewRecord("fixture", 200, results).Plugins["Fixture"]["version"]
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var values []any
	if err := json.Unmarshal(encoded, &values); err != nil {
		t.Fatal(err)
	}
	want := []any{float64(2), float64(10), "10", "2", "true", true}
	if !reflect.DeepEqual(values, want) {
		t.Fatalf("got %s; want %#v", encoded, want)
	}
}

func TestReportsRetainMixedVersionsAndEscapeData(t *testing.T) {
	result := scanner.Result{Target: "https://example.test/?x=<tag>&q='", Response: fingerprint.Target{Status: 200}, Matches: detector.Results{"3-CMS": {{"version": []any{"1.0", 2.0}, "string": "<script>\x1b[31m日本語 & \"quote\"", "certainty": 75}}}}
	for _, format := range []string{"json", "json-verbose", "xml", "magictree", "brief", "verbose", "object", "sql"} {
		t.Run(format, func(t *testing.T) {
			var out bytes.Buffer
			writer, err := NewWriter(&out, Options{Format: format})
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Write(result); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), "\x1b") {
				t.Fatal("untrusted terminal escape emitted")
			}
			switch format {
			case "json", "json-verbose":
				if !json.Valid(out.Bytes()) {
					t.Fatalf("invalid JSON: %s", out.String())
				}
			case "xml", "magictree":
				decoder := xml.NewDecoder(bytes.NewReader(out.Bytes()))
				for {
					_, err := decoder.Token()
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						t.Fatalf("invalid XML: %v\n%s", err, out.String())
					}
				}
			case "sql":
				if strings.Contains(out.String(), "<script>") {
					t.Fatal("untrusted text entered SQL syntax")
				}
			}
		})
	}
}
func TestJSONEmptyAndMultipleRecords(t *testing.T) {
	for _, count := range []int{0, 1, 2} {
		var out bytes.Buffer
		writer, err := NewWriter(&out, Options{Format: "json"})
		if err != nil {
			t.Fatal(err)
		}
		for range count {
			if err := writer.Write(scanner.Result{Target: "fixture"}); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		var values []any
		if err := json.Unmarshal(out.Bytes(), &values); err != nil {
			t.Fatal(err)
		}
		if len(values) != count {
			t.Fatal(values)
		}
	}
}
