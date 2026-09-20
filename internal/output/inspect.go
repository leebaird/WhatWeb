package output

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/scanner"
)

func verboseResults(results detector.Results) []any {
	pairs := make([]any, 0, len(results))
	for _, name := range slices.Sorted(maps.Keys(results)) {
		matches := make([]any, 0, len(results[name]))
		for _, match := range results[name] {
			matches = append(matches, jsonValue(match))
		}
		pairs = append(pairs, []any{name, matches})
	}
	return pairs
}
func jsonValue(value any) any {
	switch value := value.(type) {
	case fingerprint.Match:
		result := make(map[string]any)
		for k, v := range value {
			result[k] = jsonValue(v)
		}
		return result
	case map[string]any:
		if pattern, ok := value["regexp"].(string); ok {
			options := 0
			switch n := value["options"].(type) {
			case int:
				options = n
			case float64:
				options = int(n)
			}
			on, off := "", ""
			for _, flag := range []struct {
				name string
				mask int
			}{{"m", 4}, {"i", 1}, {"x", 2}} {
				if options&flag.mask != 0 {
					on += flag.name
				} else {
					off += flag.name
				}
			}
			if off != "" {
				on += "-" + off
			}
			return "(?" + on + ":" + pattern + ")"
		}
		result := make(map[string]any)
		for k, v := range value {
			result[k] = jsonValue(v)
		}
		return result
	case []any:
		out := make([]any, len(value))
		for i, v := range value {
			out[i] = jsonValue(v)
		}
		return out
	default:
		return value
	}
}
func inspectResults(results detector.Results) string { return inspect(verboseResults(results)) }
func inspect(value any) string {
	switch value := value.(type) {
	case nil:
		return "nil"
	case string:
		return strconv.Quote(value)
	case map[string]any:
		parts := []string{}
		for _, key := range slices.Sorted(maps.Keys(value)) {
			parts = append(parts, ":"+key+"=>"+inspect(value[key]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, len(value))
		for i, v := range value {
			parts[i] = inspect(v)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case []string:
		parts := make([]string, len(value))
		for i, v := range value {
			parts[i] = inspect(v)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return fmt.Sprint(value)
	}
}
func (w *Writer) verbose(record Record, result scanner.Result) string {
	var out strings.Builder
	title, ip, country := "<None>", "<Unknown>", "<Unknown>"
	if fields, ok := record.Plugins["Title"]; ok {
		title = joined(fields["string"])
	}
	if fields, ok := record.Plugins["IP"]; ok {
		ip = joined(fields["string"])
	}
	if fields, ok := record.Plugins["Country"]; ok {
		country = joined(fields["string"]) + ", " + joined(fields["module"])
	}
	fmt.Fprintf(&out, "WhatWeb report for %s\n%-9s : %s %s\n%-9s : %s\n%-9s : %s\n%-9s : %s\n\n", paint(escapeTerminal(record.Target), "34", w.options.Color), "Status", statusNumber(record), statusText(record), "Title", escapeTerminal(title), "IP", escapeTerminal(ip), "Country", escapeTerminal(country))
	summary := record
	summary.Plugins = maps.Clone(record.Plugins)
	for _, name := range []string{"Title", "IP", "Country"} {
		delete(summary.Plugins, name)
	}
	line := Brief(summary, w.options.Color)
	_, line, _ = strings.Cut(line, "] ")
	fmt.Fprintf(&out, "%-9s : %s\n\nDetected Plugins:\n", "Summary", line)
	for _, name := range slices.Sorted(maps.Keys(summary.Plugins)) {
		definition := w.definitions[name]
		fmt.Fprintf(&out, "[ %s ]\n", paint(escapeTerminal(name), "37", w.options.Color))
		for _, line := range wrap(definition.Description, 60) {
			fmt.Fprintf(&out, "\t%s\n", escapeTerminal(line))
		}
		out.WriteByte('\n')
		for _, match := range result.Matches[name] {
			origin, _ := match["name"].(string)
			if origin == "" {
				var parts []string
				for _, key := range []string{"text", "regexp", "ghdb", "md5", "tagpattern"} {
					if v, ok := match[key]; ok {
						parts = append(parts, fmt.Sprint(jsonValue(v)))
					}
				}
				origin = strings.Join(parts, "|")
			}
			for _, field := range append(slices.Clone(Fields), "url") {
				value, ok := match[field]
				if !ok {
					continue
				}
				if _, pattern := value.(map[string]any); pattern {
					continue
				}
				label := strings.ToUpper(field[:1]) + field[1:]
				if field == "os" {
					label = "OS"
				}
				fmt.Fprintf(&out, "\t%-13s: %s", label, escapeTerminal(joined(value)))
				if origin != "" {
					fmt.Fprintf(&out, " (from %s)", escapeTerminal(origin))
				}
				out.WriteByte('\n')
			}
			if w.options.Verbosity > 1 {
				fmt.Fprintf(&out, "\t%s\n", escapeTerminal(inspect(jsonValue(match))))
			}
		}
		if definition.Programs["aggressive"] != nil {
			out.WriteString("\tAggressive function available (check plugin file or details).\n")
		}
		if len(definition.Dorks) > 0 {
			fmt.Fprintf(&out, "\tGoogle Dorks: (%d)\n", len(definition.Dorks))
		}
		if definition.Website != "" {
			fmt.Fprintf(&out, "\tWebsite: %s\n", escapeTerminal(definition.Website))
		}
		out.WriteByte('\n')
	}
	out.WriteString("HTTP Headers:\n")
	for line := range strings.SplitSeq(strings.TrimRight(result.Response.RawHeaders, "\r\n"), "\n") {
		fmt.Fprintf(&out, "\t%s\n", escapeTerminal(strings.TrimSuffix(line, "\r")))
	}
	return out.String()
}
func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for word := range strings.FieldsSeq(text) {
		if len(line)+len(word)+1 > width && line != "" {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
