package detector

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"testing"

	"github.com/leebaird/WhatWeb/internal/catalog"
	"github.com/leebaird/WhatWeb/internal/fingerprint"
	"github.com/leebaird/WhatWeb/internal/httpx"
)

func TestEveryBundledDetector(t *testing.T) {
	data, err := catalog.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Plugins) != 1871 {
		t.Fatalf("catalog count %d", len(data.Plugins))
	}
	engine, err := New(data.Plugins)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("http://example.test/")
	target := fingerprint.NewTarget(u, 200, http.Header{"Content-Type": {"text/html"}}, []byte("<html><title>Neutral fixture</title></html>"), "")
	fetch := func(_ context.Context, req httpx.Request) (*httpx.Response, error) {
		return &httpx.Response{URL: req.URL, Status: 404, Header: make(http.Header), Body: []byte("not found")}, nil
	}
	for _, aggression := range []int{1, 3, 4} {
		t.Run(fmt.Sprint(aggression), func(t *testing.T) {
			_, err := engine.Detect(t.Context(), target, netip.MustParseAddr("127.0.0.1"), aggression, fetch, func(name string, err error) { t.Errorf("%s: %v", name, err) })
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCountryAndCharset(t *testing.T) {
	got := native("country", fingerprint.Target{}, netip.MustParseAddr("127.0.0.1"))
	if len(got) != 1 || got[0]["module"] != "ZZ" {
		t.Fatalf("country: %#v", got)
	}
	for _, tt := range []struct{ body, want string }{{"", "ASCII"}, {`<meta http-equiv="Content-Type" content="text/html; charset=utf-8">`, "UTF-8"}} {
		got := native("charset", fingerprint.Target{Body: tt.body}, netip.Addr{})
		if got[0]["string"] != tt.want {
			t.Fatalf("charset: %#v", got)
		}
	}
}
