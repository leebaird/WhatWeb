package target

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"example.com", []string{"http://example.com", "https://example.com"}},
		{"example.com:8080", []string{"http://example.com:8080"}},
		{"example.com/Path?A=B", []string{"http://example.com/Path?A=B"}},
		{"[::1]", []string{"http://[::1]", "https://[::1]"}},
		{"[::1]:8080", []string{"http://[::1]:8080"}},
		{"2001:db8::1/path", []string{"http://[2001:db8::1]/path"}},
		{"https://bücher.example/A%2fB?x=1#fragment", []string{"https://xn--bcher-kva.example/A%2fB?x=1"}},
		{"192.0.2.1-2", []string{"http://192.0.2.1", "https://192.0.2.1", "http://192.0.2.2", "https://192.0.2.2"}},
		{"192.0.2.1/31", []string{"http://192.0.2.0", "https://192.0.2.0", "http://192.0.2.1", "https://192.0.2.1"}},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			var got []string
			for target, err := range Expand(t.Context(), test.input, Options{}) {
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, target.String())
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestRangeIsLazyAndCancellable(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	count := 0
	for _, err := range Expand(ctx, "0.0.0.0/0", Options{}) {
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			return
		}
		count++
		if count == 2 {
			cancel()
		}
	}
	t.Fatal("expected cancellation without expanding the entire IPv4 space")
}

func TestRejectInvalidTargets(t *testing.T) {
	for _, input := range []string{"https://", "ftp://example.com", "http://user:secret@host:99999", "http://example.com/\nHeader", "http://[::::]", "192.0.2.9-1", "192.0.2.0/99"} {
		t.Run(input, func(t *testing.T) {
			for _, err := range Expand(t.Context(), input, Options{}) {
				if err == nil {
					t.Fatal("expected invalid target error")
				}
				if strings.Contains(err.Error(), "secret") {
					t.Fatal("error exposed credentials")
				}
			}
		})
	}
}

func TestInputLines(t *testing.T) {
	var got []string
	for line, err := range Lines(strings.NewReader("\ufeff# comment\n\n example.com \nhttps://example.org/\n")) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, line)
	}
	if !reflect.DeepEqual(got, []string{"example.com", "https://example.org/"}) {
		t.Fatal(got)
	}
}

func FuzzParseURL(f *testing.F) {
	for _, seed := range []string{"https://example.com/a?b=c", "http://[::1]:8080/", "https://bücher.example/", "http://a:99999", "\n"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := ParseURL(raw)
		if err != nil {
			return
		}
		if u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			t.Fatalf("accepted invalid URL: %q", u)
		}
		if _, err := ParseURL(u.String()); err != nil {
			t.Fatalf("normalization produced invalid URL: %v", err)
		}
	})
}
