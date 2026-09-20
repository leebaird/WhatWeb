package detector_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/detector"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/output"
)

// The corpus was compared with upstream 576e16f7 on loopback. Expectations for
// approved crash repairs are separately checked with focused, readable cases.
func TestBundledParityCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/parity.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Name, Body, Path string
		Status           int
		Headers          http.Header
		Expected         map[string]map[string]any
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures) != 1802 {
		t.Fatalf("unexpected fixture count %d", len(fixtures))
	}
	data, err := catalog.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	var definitions []catalog.Plugin
	for _, p := range data.Plugins {
		if strings.HasPrefix(p.Source, "plugins/") {
			definitions = append(definitions, p)
		}
	}
	engine, err := detector.New(definitions)
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range fixtures {
		u, err := url.Parse("http://127.0.0.1" + fixture.Path)
		if err != nil {
			t.Fatal(err)
		}
		var wire bytes.Buffer
		if err := fixture.Headers.Write(&wire); err != nil {
			t.Fatal(err)
		}
		wire.WriteString("\r\n")
		headers, err := textproto.NewReader(bufio.NewReader(&wire)).ReadMIMEHeader()
		if err != nil {
			t.Fatal(err)
		}
		target := fingerprint.NewTarget(u, fixture.Status, http.Header(headers), []byte(fixture.Body), "")
		results, err := engine.Detect(t.Context(), target, netip.MustParseAddr("127.0.0.1"), 1, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := output.NewRecord(u.String(), fixture.Status, results).Plugins
		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(encoded, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, fixture.Expected) {
			t.Errorf("%s: got %s; want %s", fixture.Name, encoded, mustJSON(fixture.Expected))
		}
	}
}
func mustJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func TestApprovedDetectorRepairs(t *testing.T) {
	data, err := catalog.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, body  string
		headers     http.Header
		field, want string
	}{
		{"phpFox", `<meta name="generator" content="cGhwRm94" /><meta name="version" content="NC44LjA=" />`, nil, "version", "4.8.0"},
		{"Polycom-SoundPoint", `<td width="200" bgcolor="#999999"><input value="admin" name="reg.1.auth.userId"/></td><td width="200" bgcolor="#999999"><input value="secret" type="password" name="reg.1.auth.password"/></td>`, http.Header{"Server": {"Polycom SoundPoint IP Telephone HTTPd"}}, "account", "admin:secret"},
		{"PROLiNK-Router", "<tr bgcolor=\"#DDDDDD\">\n<td width=40%><font size=2><b>MAC Address</b></td>\n<td width=60%><font size=2>aa:bb:cc:dd:ee:ff</td>\n</tr>", http.Header{"Server": {"Virtual Web"}}, "string", "MAC:aa:bb:cc:dd:ee:ff"},
		{"Sophos-Email-Appliance", "", http.Header{"Server": {"Sophos Email Appliance"}, "Location": {"https://mail.internal:8443/login"}}, "string", "mail.internal:8443"},
		{"Aruba-Mobility-Controller-Config-File", "logging level warnings stm\nwpa-passphrase secret", nil, "account", "WPA-Passphrase:secret"},
		{"EverFocus-CCTV", `var g_sVersion = "1.2"`, http.Header{"Server": {"http server/everfocus"}}, "module", "ERViewer.ocx/1.2"},
		{"Microsoft-Office-XML", `<Version>16.0</Version><mso-application progid="Excel.Sheet">`, nil, "version", "Excel 16.0"},
		{"pcextreme", `<td class="content">8.2 (<a href="./phpinfo.php" target="_blank">phpinfo</a>)</td>`, http.Header{"Server": {"PCX/No-Cache"}}, "string", "PHP:8.2"},
		{"SpinetiX-Hyper-Media-Player", "", http.Header{"X-Spinetix-Firmware": {"3.0"}, "X-Raperca-Version": {"2.1"}}, "module", "raperca/2.1"},
		{"Spiceworks", `<h1><img alt="Spiceworks" src="/images/logos/large.png?1234567" /></h1>`, http.Header{"Set-Cookie": {"spiceworks=0123456789abcdef0123456789abcdef; path=/"}}, "version", "1.2.34567"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var selected []catalog.Plugin
			for _, p := range data.Plugins {
				if p.Name == tt.name {
					selected = append(selected, p)
				}
			}
			engine, err := detector.New(selected)
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse("http://example.test/")
			got, err := engine.Detect(t.Context(), fingerprint.NewTarget(u, 200, tt.headers, []byte(tt.body), ""), netip.Addr{}, 1, nil, func(_ string, err error) { t.Error(err) })
			if err != nil {
				t.Fatal(err)
			}
			fields := output.NewRecord("", 200, got).Plugins[tt.name]
			found := false
			if values, ok := fields[tt.field].([]any); ok {
				for _, value := range values {
					if fmt.Sprint(value) == tt.want {
						found = true
					}
				}
			}
			if !found {
				t.Fatalf("missing %s=%q: %#v", tt.field, tt.want, fields)
			}
		})
	}
}
