package fingerprint

import (
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"testing"
)

func testTarget(t *testing.T, rawURL, body string) Target {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return NewTarget(u, 200, http.Header{"Server": {"Apache/2.4.65"}}, []byte(body), "Server: Apache/2.4.65\r\n")
}

func TestCaptureOffsetAndDeduplication(t *testing.T) {
	target := testTarget(t, "http://example.test/", `jquery-3.1.min.js jquery-3.2.js jquery-3.1.min.js`)
	for _, test := range []struct {
		offset int
		want   []string
	}{{0, []string{"3.1", "3.2"}}, {1, []string{".min"}}, {-1, []string{".min"}}, {9, []string{}}} {
		rule, err := CompileRule(map[string]any{"version": map[string]any{"regexp": `jquery-([0-9.]+)(\.min)?\.js`, "options": 0}, "offset": test.offset})
		if err != nil {
			t.Fatal(err)
		}
		matches := rule.Match(target)
		if len(matches) != 1 || !reflect.DeepEqual(matches[0]["version"], test.want) {
			t.Fatalf("offset %d: got %+v, want %v", test.offset, matches, test.want)
		}
	}
}

func TestHeaderSearchAndStatusGuards(t *testing.T) {
	target := testTarget(t, "http://example.test/path", "")
	rule, err := CompileRule(map[string]any{"version": map[string]any{"regexp": `^Apache/([\d.]+)`, "options": 1}, "search": "headers[SERVER]", "status": 200})
	if err != nil {
		t.Fatal(err)
	}
	if got := rule.Match(target); len(got) != 2 || !reflect.DeepEqual(got[0]["version"], []string{"2.4.65"}) {
		t.Fatal(got)
	}
	target.Status = 404
	if got := rule.Match(target); len(got) != 0 {
		t.Fatal("status guard did not reject match")
	}
}

func TestURLOnlyRuleDoesNotInventDetection(t *testing.T) {
	rule, err := CompileRule(map[string]any{"url": "/wp-cron.php"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rule.Match(testTarget(t, "http://example.test/wp-cron.php", ""))) != 0 {
		t.Fatal("URL existence alone incorrectly matched")
	}
}

func TestProbeURLsAreMaterializedOnceAndConstrainMatches(t *testing.T) {
	rule, err := CompileRule(map[string]any{
		"url":  map[string]any{"concat": []any{"index.php/", map[string]any{"random": "base36"}}},
		"text": "Invalid URI",
	})
	if err != nil {
		t.Fatal(err)
	}
	location := rule.URL()
	if !regexp.MustCompile(`^index\.php/[0-9a-z]{1,8}$`).MatchString(location) {
		t.Fatalf("unexpected probe URL %q", location)
	}
	if got := rule.Match(testTarget(t, "http://example.test/"+location, "Invalid URI")); len(got) == 0 {
		t.Fatal("probe response did not match")
	}
	if got := rule.Match(testTarget(t, "http://example.test/unrelated", "Invalid URI")); len(got) != 0 {
		t.Fatal("unrelated URL incorrectly matched the probe rule")
	}
	if rule.URL() != location {
		t.Fatal("probe URL changed after compilation")
	}
}

func TestBodyFingerprintAndTagPattern(t *testing.T) {
	target := testTarget(t, "http://example.test/", "hello")
	if target.MD5 != "5d41402abc4b2a76b9719d911017c592" {
		t.Fatal(target.MD5)
	}
	if target.RawResponse != target.RawHeaders+target.Body {
		t.Fatal("raw response inserted bytes absent from the reference")
	}
	if got := TagPattern(`<HTML><script>if (a<b) {} </script><BODY></BODY></HTML>`); got != "html,script,/script,body,/body,/html" {
		t.Fatal(got)
	}
}

func TestPatternFlagsAndLookahead(t *testing.T) {
	for _, test := range []struct {
		source string
		flags  int
		body   string
		match  bool
	}{
		{`^value$`, 0, "before\nvalue\nafter", true},
		{`a.b`, 0, "a\nb", false},
		{`a.b`, 4, "a\nb", true},
		{" a # comment\n b ", 2, "ab", true},
		{`"version"\s*:\s*"([^"]+)"(?=[^}]*"release"\s*:\s*"[a-z])`, 0, `{"version":"3.1","release":"abc"}`, true},
		{`"version"\s*:\s*"([^"]+)"(?=[^}]*"release"\s*:\s*"[a-z])`, 0, `{"version":"3.1","release":"123"}`, false},
	} {
		pattern, err := CompilePattern(test.source, test.flags)
		if err != nil {
			t.Fatal(err)
		}
		if got := pattern.Match(test.body); got != test.match {
			t.Fatalf("%q on %q: got %v", test.source, test.body, got)
		}
	}
}

func TestRubyRegexCompatibilityEdges(t *testing.T) {
	tests := []struct {
		pattern, input string
		count          int
	}{
		{`\w{32}?`, "", 1},
		{`a*`, "a", 2},
		{`^foo$`, "prefix\nfoo\nsuffix", 1},
		{`([\d]{7}+)`, "1234567", 1},
	}
	for _, tt := range tests {
		p, err := CompilePattern(tt.pattern, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.FindAll(tt.input, 20); len(got) != tt.count {
			t.Errorf("%s: got %d want %d", tt.pattern, len(got), tt.count)
		}
	}
}
