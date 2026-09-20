package output

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

func xmlText(text string) string {
	var clean strings.Builder
	for _, c := range text {
		if c < 32 && c != '\t' && c != '\n' && c != '\r' {
			fmt.Fprintf(&clean, "%%%02X", c)
		} else {
			clean.WriteRune(c)
		}
	}
	var out bytes.Buffer
	_ = xml.EscapeText(&out, []byte(clean.String()))
	return out.String()
}
func element(name string, value any) string {
	return "<" + name + ">" + xmlText(fmt.Sprint(value)) + "</" + name + ">"
}
func xmlRecord(record Record) string {
	var out strings.Builder
	out.WriteString("<target>\n\t" + element("uri", record.Target) + "\n\t" + element("http-status", statusNumber(record)) + "\n\t<request-config>\n")
	if headers, ok := record.RequestConfig["headers"].(map[string]string); ok {
		for _, name := range slices.Sorted(maps.Keys(headers)) {
			out.WriteString("\t\t<header>" + element("header-name", name) + element("header-value", headers[name]) + "</header>\n")
		}
	}
	if proxy, ok := record.RequestConfig["proxy"].(map[string]any); ok {
		out.WriteString("\t\t<proxy>" + element("proxy-host", fmt.Sprint(proxy["proxy_host"])+":"+fmt.Sprint(proxy["proxy_port"])) + "</proxy>\n")
	}
	out.WriteString("\t</request-config>\n")
	for _, name := range slices.Sorted(maps.Keys(record.Plugins)) {
		fields := record.Plugins[name]
		out.WriteString("\t<plugin>\n\t\t" + element("name", name) + "\n")
		if certainty, ok := fields["certainty"]; ok {
			out.WriteString("\t\t" + element("certainty", certainty) + "\n")
		}
		for _, field := range []string{"version", "os", "string", "model", "firmware", "filepath", "account", "module"} {
			var values []any
			flatten(fields[field], &values)
			for _, value := range values {
				out.WriteString("\t\t" + element(field, value) + "\n")
			}
		}
		out.WriteString("\t</plugin>\n")
	}
	out.WriteString("</target>\n")
	return out.String()
}

var xmlName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

func magicTree(record Record) string {
	u, _ := url.Parse(record.Target)
	if u == nil {
		u = &url.URL{}
	}
	hostname := u.Hostname()
	ip := ""
	if addr, err := netip.ParseAddr(hostname); err == nil {
		ip = addr.String()
		hostname = ""
	}
	if fields, ok := record.Plugins["IP"]; ok {
		ip = joined(fields["string"])
	}
	country := ""
	if fields, ok := record.Plugins["Country"]; ok {
		country = joined(fields["string"])
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	var out strings.Builder
	out.WriteString(`<testdata class="MtBranchObject"><host>` + xmlText(ip))
	if hostname != "" {
		out.WriteString(element("hostname", hostname))
	}
	var systems []string
	for _, fields := range record.Plugins {
		var values []any
		flatten(fields["os"], &values)
		for _, value := range values {
			systems = append(systems, fmt.Sprint(value))
		}
	}
	slices.Sort(systems)
	systems = slices.Compact(systems)
	for _, system := range systems {
		out.WriteString(element("os", system))
	}
	out.WriteString(element("country", country) + "<ipproto>tcp<port>" + port + "<state>open</state>")
	if u.Scheme == "https" {
		out.WriteString("<tunnel>ssl")
	}
	out.WriteString("<service>http\n")
	for _, name := range slices.Sorted(maps.Keys(record.Plugins)) {
		if name == "IP" || name == "Country" {
			continue
		}
		tag := name
		opening := "<" + name + ">"
		if !xmlName.MatchString(name) {
			tag = "plugin"
			opening = `<plugin name="` + xmlText(name) + `">`
		}
		out.WriteString("<url>" + xmlText(record.Target) + opening)
		fields := record.Plugins[name]
		if certainty, ok := fields["certainty"]; ok {
			out.WriteString(element("certainty", certainty))
		}
		var values []any
		flatten(fields["string"], &values)
		for _, value := range values {
			out.WriteString(xmlText(fmt.Sprint(value)))
		}
		for _, field := range []string{"version", "model", "firmware", "module", "account", "filepath"} {
			tag := field
			if tag == "account" {
				tag = "user"
			}
			var values []any
			flatten(fields[field], &values)
			for _, value := range values {
				out.WriteString(element(tag, value))
			}
		}
		out.WriteString("</" + tag + "></url>")
	}
	out.WriteString("</service>")
	if u.Scheme == "https" {
		out.WriteString("</tunnel>")
	}
	out.WriteString("</port></ipproto></host></testdata>\n")
	return out.String()
}
