package output

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/scanner"
)

type Options struct {
	Format        string
	Color         bool
	Sync          bool
	BufferSize    int
	Definitions   []catalog.Plugin
	RequestConfig map[string]any
	Verbosity     int
}

type Writer struct {
	out         *bufio.Writer
	options     Options
	first       bool
	closed      bool
	count       int
	definitions map[string]catalog.Plugin
}

func NewWriter(w io.Writer, options Options) (*Writer, error) {
	if options.BufferSize < 0 || options.BufferSize > 10000 {
		return nil, errors.New("output buffer size must be between 0 and 10000")
	}
	writer := &Writer{out: bufio.NewWriterSize(w, 64<<10), options: options, first: true, definitions: make(map[string]catalog.Plugin)}
	for _, definition := range options.Definitions {
		writer.definitions[definition.Name] = definition
	}
	var header string
	switch options.Format {
	case "brief", "verbose", "object", "json-verbose":
	case "json":
		header = "[\n"
	case "xml":
		header = `<?xml version="1.0" encoding="UTF-8"?><?xml-stylesheet type="text/xml" href="whatweb.xsl"?>` + "\n<log>\n"
	case "magictree":
		header = `<?xml version="1.0" encoding="UTF-8"?>` + "\n<magictree class=\"MtBranchObject\">\n"
	case "sql":
		data, err := json.Marshal(options.RequestConfig)
		if err != nil {
			return nil, err
		}
		header = "INSERT INTO request_configs (value) VALUES (" + sqlText(string(data)) + ");\nSET @whatweb_config_id = LAST_INSERT_ID();\n"
	case "sql-create":
		header = sqlSchema(options.Definitions)
	default:
		return nil, fmt.Errorf("unsupported output format %q", options.Format)
	}
	if _, err := writer.out.WriteString(header); err != nil {
		return nil, err
	}
	return writer, nil
}

func (w *Writer) Write(result scanner.Result) error {
	if w.closed {
		return errors.New("output is closed")
	}
	record := NewRecord(result.Target, result.Response.Status, result.Matches)
	record.RequestConfig = w.options.RequestConfig
	if record.RequestConfig == nil {
		record.RequestConfig = map[string]any{}
	}
	var text string
	switch w.options.Format {
	case "brief":
		text = Brief(record, w.options.Color) + "\n"
	case "verbose":
		text = w.verbose(record, result) + "\n"
	case "object":
		text = fmt.Sprintf("Identifying: %s\nHTTP-Status: %s\n%s\n\n", escapeTerminal(record.Target), statusNumber(record), inspectResults(result.Matches))
	case "json":
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if !w.first {
			text = ",\n"
		}
		text += string(data) + "\n"
	case "json-verbose":
		data, err := json.Marshal([]any{record.Target, record.HTTPStatus, verboseResults(result.Matches)})
		if err != nil {
			return err
		}
		text = string(data) + "\n"
	case "xml":
		text = xmlRecord(record)
	case "magictree":
		text = magicTree(record)
	case "sql":
		text = sqlRecord(record)
	case "sql-create":
		return nil
	}
	w.first = false
	if _, err := w.out.WriteString(text); err != nil {
		return err
	}
	w.count++
	if w.options.Sync || w.options.BufferSize <= 1 || w.count >= w.options.BufferSize {
		w.count = 0
		return w.out.Flush()
	}
	return nil
}
func (w *Writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	var footer string
	switch w.options.Format {
	case "json":
		footer = "]\n"
	case "xml":
		footer = "</log>\n"
	case "magictree":
		footer = "</magictree>\n"
	}
	if _, err := w.out.WriteString(footer); err != nil {
		return err
	}
	return w.out.Flush()
}

func Brief(record Record, color bool) string {
	var results []string
	for _, name := range slices.Sorted(maps.Keys(record.Plugins)) {
		fields := record.Plugins[name]
		certainty := 100.0
		if n, ok := fields["certainty"].(float64); ok {
			certainty = n
		}
		prefix := ""
		if certainty < 100 {
			prefix = certaintyWord(certainty) + " "
		}
		var text strings.Builder
		text.WriteString(prefix + paint(escapeTerminal(name), "37", color))
		for _, field := range []string{"version", "os", "string", "account", "model", "firmware", "filepath", "module"} {
			value := joined(fields[field])
			if value == "" {
				continue
			}
			code := "90"
			switch field {
			case "version":
				code = "32"
			case "os", "module":
				code = "31"
			case "account":
				code = "36"
			case "model", "firmware", "filepath":
				code = "32"
			}
			if field == "string" && name == "HTTPServer" {
				code = "36"
			}
			if field == "string" && name == "Title" {
				code = "33"
			}
			if field == "account" && !color {
				text.WriteString(" ")
			}
			text.WriteString("[" + paint(escapeTerminal(value), code, color) + "]")
		}
		results = append(results, text.String())
	}
	return fmt.Sprintf("%s [%s %s] %s", paint(escapeTerminal(record.Target), "34", color), statusNumber(record), statusText(record), strings.Join(results, ", "))
}
func statusNumber(record Record) string {
	if record.HTTPStatus == nil {
		return ""
	}
	return strconv.Itoa(*record.HTTPStatus)
}
func statusText(record Record) string {
	if record.HTTPStatus == nil {
		return "Unassigned"
	}
	text := http.StatusText(*record.HTTPStatus)
	if text == "" {
		return "Unassigned"
	}
	return text
}
func joined(value any) string {
	var values []any
	flatten(value, &values)
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = fmt.Sprint(v)
	}
	return strings.Join(parts, ",")
}
func certaintyWord(value float64) string {
	if value < 50 {
		return "maybe"
	}
	if value < 100 {
		return "probably"
	}
	return "certain"
}
func paint(value, code string, enabled bool) string {
	if !enabled {
		return value
	}
	return "\x1b[" + code + "m" + value + "\x1b[0m"
}
func escapeTerminal(text string) string {
	var result strings.Builder
	for _, c := range text {
		if c < 32 || c == 127 || c >= 0x80 && c <= 0x9f {
			fmt.Fprintf(&result, "%%%02X", c)
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}
